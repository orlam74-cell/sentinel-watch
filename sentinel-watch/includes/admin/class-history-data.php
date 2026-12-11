<?php
/**
 * Data for the file history screens.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

use NalO\SentinelWatch\Core\Redactor;
use NalO\SentinelWatch\Storage\Contents_Repo;
use NalO\SentinelWatch\Storage\Events_Repo;
use NalO\SentinelWatch\Storage\Files_Repo;
use NalO\SentinelWatch\Storage\Scans_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * History data.
 */
final class History_Data {

	public const PER_PAGE = 50;

	/**
	 * Event labels.
	 *
	 * @return array<string,string>
	 */
	public static function event_labels(): array {
		return array(
			Events_Repo::ADDED    => __( 'Added', 'sentinel-watch' ),
			Events_Repo::MODIFIED => __( 'Changed', 'sentinel-watch' ),
			Events_Repo::DELETED  => __( 'Removed', 'sentinel-watch' ),
			Events_Repo::UPDATED  => __( 'Changed by update', 'sentinel-watch' ),
		);
	}

	/**
	 * Listing.
	 *
	 * @param array<string,mixed> $args event, search, scan_id, paged.
	 * @return array<string,mixed>
	 */
	public static function listing( array $args ): array {
		$event = array_key_exists( (string) $args['event'], self::event_labels() ) ? (string) $args['event'] : '';
		$paged = max( 1, (int) $args['paged'] );
		$query = Events_Repo::query(
			array(
				'event'   => $event,
				'search'  => (string) $args['search'],
				'scan_id' => (int) $args['scan_id'],
				'limit'   => self::PER_PAGE,
				'offset'  => ( $paged - 1 ) * self::PER_PAGE,
			)
		);
		return array(
			'rows'    => $query['rows'],
			'total'   => $query['total'],
			'paged'   => $paged,
			'event'   => $event,
			'search'  => (string) $args['search'],
			'scan_id' => (int) $args['scan_id'],
			'scans'   => Scans_Repo::recent( 30 ),
		);
	}

	/**
	 * One event with its diff when both versions were stored.
	 *
	 * @param int $event_id Event id.
	 * @return array<string,mixed>
	 */
	public static function detail( int $event_id ): array {
		$event = Events_Repo::get( $event_id );
		if ( ! $event ) {
			return array( 'event' => null );
		}
		$file   = Files_Repo::get( (int) $event->file_id );
		$old    = $event->old_sha256 ? Contents_Repo::get( (int) $event->file_id, (string) $event->old_sha256 ) : null;
		$new    = $event->new_sha256 ? Contents_Repo::get( (int) $event->file_id, (string) $event->new_sha256 ) : null;
		$ops    = null;
		$hunks  = array();
		$counts = null;
		if ( Events_Repo::DELETED === $event->event && null !== $old ) {
			$new = '';
		}
		if ( Events_Repo::ADDED === $event->event && null !== $new ) {
			$old = '';
		}
		if ( null !== $old && null !== $new ) {
			// Stored versions are already redacted; redact again in case of older data.
			$ops    = Diff::lines( Redactor::redact( $old ), Redactor::redact( $new ) );
			$counts = Diff::summary( $ops );
			$hunks  = Diff::hunks( $ops, 3 );
		}
		$timeline = Events_Repo::query(
			array(
				'file_id' => (int) $event->file_id,
				'limit'   => 20,
			)
		);
		return array(
			'event'    => $event,
			'file'     => $file,
			'has_diff' => null !== $ops,
			'hunks'    => $hunks,
			'counts'   => $counts,
			'timeline' => $timeline['rows'],
			'scan'     => Scans_Repo::get( (int) $event->scan_id ),
			'diffable' => $file ? \NalO\SentinelWatch\Core\Paths::is_critical( (string) $file->path ) : false,
		);
	}
}
