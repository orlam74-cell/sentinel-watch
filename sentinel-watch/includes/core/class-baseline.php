<?php
/**
 * Baseline approval: the administrator fixes the current state as the trusted reference.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

use NalO\SentinelWatch\Storage\Audit_Log;
use NalO\SentinelWatch\Storage\Files_Repo;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Scans_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Baseline.
 */
final class Baseline {

	public const OPTION = 'sntw_baseline';

	/**
	 * Baseline info or null.
	 *
	 * @return array{locked_at:string,user_id:int,scan_id:int,open_findings:int,files:int}|null
	 */
	public static function info(): ?array {
		$value = get_option( self::OPTION );
		return is_array( $value ) && ! empty( $value['locked_at'] ) ? $value : null;
	}

	/**
	 * Is a baseline locked?
	 */
	public static function is_locked(): bool {
		return null !== self::info();
	}

	/**
	 * Unix time the baseline was locked, 0 if never.
	 */
	public static function locked_time(): int {
		$info = self::info();
		return $info ? (int) strtotime( $info['locked_at'] . ' UTC' ) : 0;
	}

	/**
	 * Lock the baseline at the current state of the latest finished scan.
	 *
	 * @param string $reason Optional reason.
	 * @return array{ok:bool,message:string,files?:int,open?:int}
	 */
	public static function lock( string $reason = '' ): array {
		if ( Scans_Repo::running() ) {
			return array(
				'ok'      => false,
				'message' => __( 'A scan is running. Wait until it has finished before locking the baseline.', 'sentinel-watch' ),
			);
		}
		$latest = Scans_Repo::latest_finished();
		if ( ! $latest ) {
			return array(
				'ok'      => false,
				'message' => __( 'Run a scan first. The baseline is based on the latest finished scan.', 'sentinel-watch' ),
			);
		}
		$counts = Findings_Repo::open_counts();
		$open   = array_sum( $counts ) - (int) ( $counts[ Severity::INFO ] ?? 0 );
		$files  = Files_Repo::lock_baseline();
		$info   = array(
			'locked_at'     => current_time( 'mysql', true ),
			'user_id'       => get_current_user_id(),
			'scan_id'       => (int) $latest->id,
			'open_findings' => $open,
			'files'         => $files,
		);
		update_option( self::OPTION, $info, false );
		Audit_Log::add( 'baseline_lock', 'baseline', (string) $latest->id, $reason, $info );
		return array(
			'ok'      => true,
			'message' => sprintf(
				/* translators: 1: number of files, 2: number of open findings. */
				__( 'Baseline locked with %1$d files. %2$d findings were still open.', 'sentinel-watch' ),
				$files,
				$open
			),
			'files'   => $files,
			'open'    => $open,
		);
	}

	/**
	 * Accept the current content of one file into the baseline (used when an integrity finding is trusted).
	 *
	 * @param string $path   Relative path.
	 * @param string $sha256 Hash that was reviewed.
	 */
	public static function accept_file( string $path, string $sha256 ): void {
		$file = Files_Repo::get_by_path( $path );
		if ( ! $file ) {
			return;
		}
		if ( null !== $file->deleted_at ) {
			Files_Repo::update( (int) $file->id, array( 'baseline_sha256' => null ) );
			return;
		}
		if ( hash_equals( (string) $file->sha256, $sha256 ) ) {
			Files_Repo::update( (int) $file->id, array( 'baseline_sha256' => $sha256 ) );
		}
	}
}
