<?php
/**
 * Review decisions on findings: trusted, ignored, reassess. Used by the admin screens, REST and WP-CLI.
 *
 * Decisions never change the original scan data: only the status columns of a finding change,
 * every decision is written to the audit log, and trust is tied to the exact file hash.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

use NalO\SentinelWatch\Core\Baseline;
use NalO\SentinelWatch\Core\Settings;
use NalO\SentinelWatch\Storage\Files_Repo;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Trust_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Review service.
 */
final class Review_Service {

	public const ACTIONS = array( 'trust', 'ignore', 'reassess' );
	public const SCOPES  = array( 'finding', 'file', 'dir' );

	/**
	 * Apply a review action.
	 *
	 * @param string $action trust|ignore|reassess.
	 * @param string $scope  finding (the given ids), file (all findings of the files of the given ids) or dir.
	 * @param int[]  $ids    Finding ids.
	 * @param string $reason Optional reason.
	 * @param string $dir    Directory (relative) when scope is dir.
	 * @return array{ok:bool,count:int,message:string}
	 */
	public static function apply( string $action, string $scope, array $ids, string $reason = '', string $dir = '' ): array {
		if ( ! in_array( $action, self::ACTIONS, true ) || ! in_array( $scope, self::SCOPES, true ) ) {
			return array(
				'ok'      => false,
				'count'   => 0,
				'message' => __( 'Unknown action.', 'sentinel-watch' ),
			);
		}
		$reason = sanitize_textarea_field( $reason );
		$status = array(
			'trust'    => Findings_Repo::STATUS_TRUSTED,
			'ignore'   => Findings_Repo::STATUS_IGNORED,
			'reassess' => Findings_Repo::STATUS_OPEN,
		)[ $action ];

		$target_ids = array();
		if ( 'dir' === $scope ) {
			$dir = Settings::normalize_relative_path( $dir );
			if ( '' === $dir ) {
				return array(
					'ok'      => false,
					'count'   => 0,
					'message' => __( 'Choose a valid folder inside the WordPress installation.', 'sentinel-watch' ),
				);
			}
			$target_ids = Findings_Repo::ids_under( $dir, true );
			if ( 'reassess' === $action ) {
				Trust_Repo::remove_for_path( $dir );
			} else {
				Trust_Repo::add( 'dir', $dir, 'trust' === $action ? 'trusted' : 'ignored', Files_Repo::hashes_under( $dir ), $reason );
			}
		} else {
			$rows = array();
			foreach ( array_unique( array_map( 'intval', $ids ) ) as $id ) {
				$row = Findings_Repo::get( $id );
				if ( $row ) {
					$rows[] = $row;
				}
			}
			if ( 'file' === $scope ) {
				$paths = array();
				foreach ( $rows as $row ) {
					if ( self::is_file_path( (string) $row->path ) ) {
						$paths[ (string) $row->path ] = true;
					} else {
						$target_ids[] = (int) $row->id;
					}
				}
				foreach ( array_keys( $paths ) as $path ) {
					$target_ids = array_merge( $target_ids, Findings_Repo::ids_under( $path, false ) );
					if ( 'reassess' === $action ) {
						Trust_Repo::remove_for_path( $path );
						continue;
					}
					$file = Files_Repo::get_by_path( $path );
					if ( $file && null === $file->deleted_at ) {
						Trust_Repo::add( 'file', $path, 'trust' === $action ? 'trusted' : 'ignored', array( $path => (string) $file->sha256 ), $reason );
					}
				}
			} else {
				$target_ids = array_map(
					static function ( $row ) {
						return (int) $row->id;
					},
					$rows
				);
			}
		}

		$target_ids = array_values( array_unique( array_map( 'intval', $target_ids ) ) );
		if ( ! $target_ids ) {
			return array(
				'ok'      => false,
				'count'   => 0,
				'message' => __( 'No matching findings were found.', 'sentinel-watch' ),
			);
		}

		$updated = Findings_Repo::set_status( $target_ids, $status, $reason );
		foreach ( $updated as $row ) {
			// Trusting a file change accepts exactly that file version into the baseline.
			if ( Findings_Repo::STATUS_TRUSTED === $status && self::is_integrity_rule( (string) $row->rule_id ) && '' !== (string) $row->file_sha256 ) {
				Baseline::accept_file( (string) $row->path, (string) $row->file_sha256 );
			}
			if ( Findings_Repo::STATUS_TRUSTED === $status && 'int.deleted' === (string) $row->rule_id ) {
				Baseline::accept_file( (string) $row->path, '' );
			}
		}

		$messages = array(
			/* translators: %d: number of findings. */
			'trust'    => _n( '%d finding marked as trusted.', '%d findings marked as trusted.', count( $updated ), 'sentinel-watch' ),
			/* translators: %d: number of findings. */
			'ignore'   => _n( '%d finding marked as ignored.', '%d findings marked as ignored.', count( $updated ), 'sentinel-watch' ),
			/* translators: %d: number of findings. */
			'reassess' => _n( '%d finding needs review again.', '%d findings need review again.', count( $updated ), 'sentinel-watch' ),
		);
		return array(
			'ok'      => true,
			'count'   => count( $updated ),
			'message' => sprintf( $messages[ $action ], count( $updated ) ),
		);
	}

	/**
	 * Rules whose trust also moves the file baseline.
	 *
	 * @param string $rule_id Rule id.
	 */
	private static function is_integrity_rule( string $rule_id ): bool {
		return str_starts_with( $rule_id, 'int.' ) || in_array( $rule_id, array( 'core.modified', 'core.extra_file', 'plugin.modified', 'plugin.extra_file' ), true );
	}

	/**
	 * Is this a file path (not an endpoint or a pseudo path)?
	 *
	 * @param string $path Path.
	 */
	public static function is_file_path( string $path ): bool {
		return '' !== $path && '/' !== $path[0] && ! in_array( $path, array( 'wordpress-core', 'server/php', 'vulnerability-data' ), true ) && ! str_starts_with( $path, 'plugin:' ) && ! str_starts_with( $path, 'theme:' );
	}
}
