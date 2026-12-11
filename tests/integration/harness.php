<?php
/**
 * Test harness, run inside the test container with: wp eval-file harness.php <command> [args].
 * Not part of the plugin ZIP.
 *
 * @package NalO\SentinelWatch\Tests
 */

use NalO\SentinelWatch\Admin\Export;
use NalO\SentinelWatch\Admin\History_Data;
use NalO\SentinelWatch\Core\Scan_Runner;
use NalO\SentinelWatch\Storage\Events_Repo;
use NalO\SentinelWatch\Storage\Files_Repo;
use NalO\SentinelWatch\Storage\Scans_Repo;
use NalO\SentinelWatch\Storage\Schema;

$cmd = $args[0] ?? '';
$out = array();

/**
 * Scan row as array.
 *
 * @param int $id Scan id.
 */
function sntw_t_scan( int $id ): array {
	$scan = Scans_Repo::get( $id );
	if ( ! $scan ) {
		return array();
	}
	$row = (array) $scan;
	unset( $row['state'] );
	$row['incomplete'] = $row['incomplete'] ? json_decode( $row['incomplete'], true ) : array();
	return $row;
}

switch ( $cmd ) {
	case 'scan':
		// Full scan with captured e-mails and outgoing HTTP requests.
		$mails = array();
		$hosts = array();
		add_filter(
			'pre_wp_mail',
			static function ( $return, $atts ) use ( &$mails ) {
				$mails[] = $atts;
				return true;
			},
			10,
			2
		);
		add_filter(
			'pre_http_request',
			static function ( $pre, $parsed, $url ) use ( &$hosts ) {
				$hosts[] = (string) wp_parse_url( $url, PHP_URL_HOST ) . ' ' . (string) wp_parse_url( $url, PHP_URL_PATH ) . ' UA=' . ( $parsed['user-agent'] ?? '' );
				return $pre;
			},
			10,
			3
		);
		$start = Scan_Runner::start( 'cli' );
		if ( empty( $start['ok'] ) ) {
			$out = array( 'error' => $start['message'] );
			break;
		}
		$final = Scan_Runner::run_to_end( (int) $start['scan_id'] );
		$out   = array(
			'scan'  => sntw_t_scan( (int) $start['scan_id'] ),
			'final' => $final,
			'mails' => $mails,
			'hosts' => $hosts,
		);
		break;

	case 'partial':
		// Start a scan and run a few short batches, then stop as if the process died.
		$batches = (int) ( $args[1] ?? 2 );
		$budget  = (float) ( $args[2] ?? 0.3 );
		$start   = Scan_Runner::start( 'cli' );
		$id      = (int) $start['scan_id'];
		$p       = array();
		// Stop in the middle of the walk phase, as if the PHP process died there.
		for ( $i = 0; $i < 200; $i++ ) {
			$p = Scan_Runner::run_batch( $id, $budget );
			if ( $i + 1 >= $batches && 'walk' === ( $p['phase'] ?? '' ) && ( $p['files'] ?? 0 ) > 0 ) {
				break;
			}
			if ( ! empty( $p['done'] ) ) {
				break;
			}
		}
		$out = array(
			'scan_id'  => $id,
			'progress' => $p,
		);
		break;

	case 'latest':
		$latest = Scans_Repo::latest_finished();
		$out    = $latest ? sntw_t_scan( (int) $latest->id ) : array();
		break;

	case 'export':
		$file = get_temp_dir() . 'sntw-export-test.csv';
		$fh   = fopen( $file, 'w' ); // phpcs:ignore
		$n    = Export::write( $fh, array( 'status' => 'all' ) );
		fclose( $fh ); // phpcs:ignore
		$out = array(
			'rows'    => $n,
			'content' => file_get_contents( $file ), // phpcs:ignore
		);
		break;

	case 'contents':
		global $wpdb;
		$table = Schema::table( 'file_contents' );
		$rows  = $wpdb->get_results( "SELECT file_id, sha256, content FROM {$table}" ); // phpcs:ignore
		$all   = '';
		foreach ( $rows as $row ) {
			$all .= gzuncompress( $row->content ) . "\n";
		}
		$out = array(
			'count'   => count( $rows ),
			'content' => $all,
		);
		break;

	case 'history':
		$path  = (string) ( $args[1] ?? '' );
		$file  = Files_Repo::get_by_path( $path );
		$query = $file ? Events_Repo::query(
			array(
				'file_id' => (int) $file->id,
				'limit'   => 1,
			)
		) : array( 'rows' => array() );
		if ( ! $query['rows'] ) {
			$out = array( 'error' => 'no event' );
			break;
		}
		$detail = History_Data::detail( (int) $query['rows'][0]->id );
		$lines  = array();
		foreach ( $detail['hunks'] as $hunk ) {
			foreach ( $hunk as $op ) {
				if ( ' ' !== $op['type'] ) {
					$lines[] = $op['type'] . $op['text'];
				}
			}
		}
		$out = array(
			'event'    => $detail['event']->event,
			'has_diff' => $detail['has_diff'],
			'counts'   => $detail['counts'],
			'changed'  => $lines,
		);
		break;

	case 'secrets':
		// Values that must never appear in output.
		$keys = array( 'DB_PASSWORD', 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
		foreach ( $keys as $key ) {
			$out[ $key ] = defined( $key ) ? constant( $key ) : '';
		}
		break;

	default:
		$out = array( 'error' => 'unknown command' );
}

echo wp_json_encode( $out, JSON_UNESCAPED_SLASHES );
