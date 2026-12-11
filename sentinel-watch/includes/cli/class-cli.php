<?php
/**
 * WP-CLI commands: wp sentinel-watch scan|status|findings|baseline|review.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Cli;

use NalO\SentinelWatch\Admin\Export;
use NalO\SentinelWatch\Admin\Review_Service;
use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Core\Baseline;
use NalO\SentinelWatch\Core\Lock;
use NalO\SentinelWatch\Core\Quarantine;
use NalO\SentinelWatch\Core\Scan_Runner;
use NalO\SentinelWatch\Core\Score;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Detection\Rules;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Scans_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Security and malware scanner with manual quarantine.
 */
final class Cli {

	/**
	 * Register the command.
	 */
	public static function register(): void {
		if ( class_exists( '\WP_CLI' ) ) {
			\WP_CLI::add_command( SNTW_SLUG, self::class );
		}
	}

	/**
	 * Run a full scan in this process.
	 *
	 * ## OPTIONS
	 *
	 * [--resume]
	 * : Continue an interrupted scan instead of refusing.
	 *
	 * [--quiet-progress]
	 * : Do not print progress lines.
	 *
	 * ## EXAMPLES
	 *
	 *     wp sentinel-watch scan
	 *     wp sentinel-watch scan --resume
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function scan( array $args, array $assoc_args ): void {
		unset( $args );
		$running = Scans_Repo::running();
		if ( $running ) {
			if ( empty( $assoc_args['resume'] ) ) {
				\WP_CLI::error( sprintf( 'Scan #%d is still running or was interrupted. Use --resume to continue it.', (int) $running->id ) );
			}
			if ( Lock::is_active( Lock::BATCH_LOCK ) ) {
				\WP_CLI::error( 'A batch of this scan is active in another process. Try again in a minute.' );
			}
			$scan_id = (int) $running->id;
			\WP_CLI::log( sprintf( 'Resuming scan #%d at phase "%s".', $scan_id, (string) $running->phase ) );
		} else {
			$start = Scan_Runner::start( 'cli' );
			if ( empty( $start['ok'] ) ) {
				\WP_CLI::error( (string) $start['message'] );
			}
			$scan_id = (int) $start['scan_id'];
			\WP_CLI::log( sprintf( 'Scan #%d started.', $scan_id ) );
		}

		$quiet = ! empty( $assoc_args['quiet-progress'] );
		$last  = '';
		$final = Scan_Runner::run_to_end(
			$scan_id,
			static function ( array $p ) use ( $quiet, &$last ) {
				if ( $quiet ) {
					return;
				}
				$line = sprintf( '%3d%%  %s  (%d files)', (int) ( $p['percent'] ?? 0 ), (string) ( $p['phase_label'] ?? '' ), (int) ( $p['files'] ?? 0 ) );
				if ( $line !== $last ) {
					\WP_CLI::log( $line );
					$last = $line;
				}
			}
		);
		if ( ! empty( $final['error'] ) ) {
			\WP_CLI::error( (string) ( $final['message'] ?? 'Scan failed.' ) );
		}
		$this->print_scan_summary( $scan_id );
	}

	/**
	 * Show the status of the latest scan, the score and the baseline.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 * ---
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function status( array $args, array $assoc_args ): void {
		unset( $args );
		$latest   = Scans_Repo::latest_finished();
		$running  = Scans_Repo::running();
		$counts   = Findings_Repo::open_counts();
		$baseline = Baseline::info();
		$data     = array(
			'running_scan'       => $running ? sprintf( '#%d (%s)', (int) $running->id, (string) $running->phase ) : 'none',
			'last_scan'          => $latest ? sprintf( '#%d %s UTC (%s)', (int) $latest->id, (string) $latest->finished_at, (string) $latest->status ) : 'never',
			'score'              => $latest ? Score::calculate( $counts ) : 'n/a',
			'open_critical'      => (int) $counts[ Severity::CRITICAL ],
			'open_high'          => (int) $counts[ Severity::HIGH ],
			'open_medium'        => (int) $counts[ Severity::MEDIUM ],
			'open_low'           => (int) $counts[ Severity::LOW ],
			'open_informational' => (int) $counts[ Severity::INFO ],
			'baseline'           => $baseline ? sprintf( 'locked %s UTC, %d files', $baseline['locked_at'], (int) $baseline['files'] ) : 'not locked',
		);
		if ( $latest && ! empty( $latest->incomplete ) ) {
			$reasons = array();
			foreach ( (array) json_decode( (string) $latest->incomplete, true ) as $reason ) {
				$reasons[] = Scan_Runner::reason_text( (array) $reason );
			}
			$data['incomplete'] = implode( ' ', array_filter( $reasons ) );
		}
		if ( 'json' === ( $assoc_args['format'] ?? 'table' ) ) {
			\WP_CLI::line( (string) wp_json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
			return;
		}
		$rows = array();
		foreach ( $data as $key => $value ) {
			$rows[] = array(
				'field' => $key,
				'value' => (string) $value,
			);
		}
		\WP_CLI\Utils\format_items( 'table', $rows, array( 'field', 'value' ) );
	}

	/**
	 * List findings.
	 *
	 * ## OPTIONS
	 *
	 * [--severity=<severity>]
	 * : Only this risk level.
	 * ---
	 * options:
	 *   - critical
	 *   - high
	 *   - medium
	 *   - low
	 *   - info
	 * ---
	 *
	 * [--status=<status>]
	 * : active (needs review, default), trusted, ignored, resolved or all.
	 * ---
	 * default: active
	 * ---
	 *
	 * [--module=<module>]
	 * : Scanner id (integrity, core, files, php, malware, htaccess, config, rest).
	 *
	 * [--limit=<limit>]
	 * : Maximum rows.
	 * ---
	 * default: 500
	 * ---
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp sentinel-watch findings --severity=critical --format=table
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function findings( array $args, array $assoc_args ): void {
		unset( $args );
		$filters = array(
			'status' => (string) ( $assoc_args['status'] ?? 'active' ),
			'limit'  => max( 1, (int) ( $assoc_args['limit'] ?? 500 ) ),
		);
		if ( ! empty( $assoc_args['severity'] ) ) {
			$filters['severity'] = (string) $assoc_args['severity'];
		}
		if ( ! empty( $assoc_args['module'] ) ) {
			$filters['module'] = (string) $assoc_args['module'];
		}
		$format = (string) ( $assoc_args['format'] ?? 'table' );
		$result = Findings_Repo::query( $filters );
		$labels = Ui::status_labels();
		$rows   = array();
		foreach ( $result['rows'] as $row ) {
			$status = ( Findings_Repo::STATUS_OPEN === $row->status && null !== $row->resolved_scan_id ) ? Findings_Repo::STATUS_RESOLVED : (string) $row->status;
			$item   = array(
				'id'       => (int) $row->id,
				'severity' => Severity::label( (string) $row->severity ),
				'module'   => (string) $row->module,
				'rule'     => (string) $row->rule_id,
				'title'    => Rules::get( (string) $row->rule_id )['title'],
				'path'     => (string) $row->path,
				'line'     => (int) $row->line,
				'status'   => $labels[ $status ] ?? $status,
				'found'    => (string) $row->created_at,
			);
			if ( 'csv' === $format ) {
				$item = array_map(
					static function ( $v ) {
						return is_string( $v ) ? Export::cell( $v ) : $v;
					},
					$item
				);
			}
			$rows[] = $item;
		}
		if ( ! $rows && 'table' === $format ) {
			\WP_CLI::success( 'No findings match these filters.' );
			return;
		}
		\WP_CLI\Utils\format_items( $format, $rows, array( 'id', 'severity', 'module', 'rule', 'title', 'path', 'line', 'status', 'found' ) );
	}

	/**
	 * Lock the baseline or show its status.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : approve or status.
	 * ---
	 * options:
	 *   - approve
	 *   - status
	 * ---
	 *
	 * [--reason=<reason>]
	 * : Reason stored in the review log.
	 *
	 * [--yes]
	 * : Do not ask for confirmation.
	 *
	 * ## EXAMPLES
	 *
	 *     wp sentinel-watch baseline approve --reason="Reviewed after launch"
	 *     wp sentinel-watch baseline status
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function baseline( array $args, array $assoc_args ): void {
		$action = $args[0] ?? 'status';
		if ( 'status' === $action ) {
			$info = Baseline::info();
			if ( ! $info ) {
				\WP_CLI::log( 'The baseline is not locked yet.' );
				return;
			}
			\WP_CLI::log( sprintf( 'Locked on %s UTC from scan #%d with %d files (%d findings were open).', $info['locked_at'], (int) $info['scan_id'], (int) $info['files'], (int) $info['open_findings'] ) );
			return;
		}
		$counts = Findings_Repo::open_counts();
		$open   = array_sum( $counts ) - (int) $counts[ Severity::INFO ];
		\WP_CLI::confirm( sprintf( '%d findings still need review. Lock the baseline at the current state?', $open ), $assoc_args );
		$result = Baseline::lock( sanitize_textarea_field( (string) ( $assoc_args['reason'] ?? '' ) ) );
		if ( ! $result['ok'] ) {
			\WP_CLI::error( $result['message'] );
		}
		\WP_CLI::success( $result['message'] );
	}

	/**
	 * Review findings: mark them as trusted, ignored or to be reviewed again.
	 *
	 * ## OPTIONS
	 *
	 * <id>...
	 * : Finding ids.
	 *
	 * --action=<action>
	 * : Decision.
	 * ---
	 * options:
	 *   - trust
	 *   - ignore
	 *   - reassess
	 * ---
	 *
	 * [--scope=<scope>]
	 * : finding (default) or file (all findings in the same files).
	 * ---
	 * default: finding
	 * options:
	 *   - finding
	 *   - file
	 * ---
	 *
	 * [--reason=<reason>]
	 * : Reason stored in the review log.
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function review( array $args, array $assoc_args ): void {
		$result = Review_Service::apply(
			(string) $assoc_args['action'],
			(string) ( $assoc_args['scope'] ?? 'finding' ),
			array_map( 'intval', $args ),
			(string) ( $assoc_args['reason'] ?? '' )
		);
		if ( ! $result['ok'] ) {
			\WP_CLI::error( $result['message'] );
		}
		\WP_CLI::success( $result['message'] );
	}

	/**
	 * Manual quarantine: list, add (by finding id), restore or delete permanently.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : What to do.
	 * ---
	 * options:
	 *   - list
	 *   - add
	 *   - restore
	 *   - delete
	 * ---
	 *
	 * [<id>]
	 * : Finding id for add; quarantine id for restore and delete.
	 *
	 * [--reason=<reason>]
	 * : Reason stored in the review log.
	 *
	 * [--yes]
	 * : Do not ask for confirmation (add and delete).
	 *
	 * [--format=<format>]
	 * : Output format for list.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp sentinel-watch quarantine list
	 *     wp sentinel-watch quarantine add 42 --reason="Unknown file" --yes
	 *     wp sentinel-watch quarantine restore 3
	 *     wp sentinel-watch quarantine delete 3 --yes
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function quarantine( array $args, array $assoc_args ): void {
		$action = $args[0] ?? 'list';
		$id     = isset( $args[1] ) ? absint( $args[1] ) : 0;
		$reason = sanitize_textarea_field( (string) ( $assoc_args['reason'] ?? '' ) );
		if ( 'list' === $action ) {
			$rows = array();
			foreach ( Quarantine::all() as $row ) {
				$rows[] = array(
					'id'      => (int) $row->id,
					'path'    => (string) $row->path,
					'status'  => (string) $row->status,
					'size'    => (int) $row->size,
					'sha256'  => (string) $row->sha256,
					'created' => (string) $row->created_at,
				);
			}
			\WP_CLI\Utils\format_items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'id', 'path', 'status', 'size', 'sha256', 'created' ) );
			return;
		}
		if ( ! $id ) {
			\WP_CLI::error( 'Give an id.' );
		}
		if ( 'add' === $action ) {
			$finding = Findings_Repo::get( $id );
			if ( ! $finding ) {
				\WP_CLI::error( sprintf( 'Finding %d not found.', $id ) );
			}
			$refusal = Quarantine::refusal( (string) $finding->path );
			if ( '' !== $refusal ) {
				\WP_CLI::error( $refusal );
			}
			\WP_CLI::confirm( sprintf( 'Move %s to quarantine? It is removed from the website and can be restored later.', (string) $finding->path ), $assoc_args );
			$result = Quarantine::place( (string) $finding->path, $reason );
		} elseif ( 'restore' === $action ) {
			$result = Quarantine::restore( $id, $reason );
		} else {
			$row = Quarantine::get( $id );
			\WP_CLI::confirm( sprintf( 'Delete the quarantine copy of %s permanently? It cannot be restored afterwards.', $row ? (string) $row->path : '#' . $id ), $assoc_args );
			$result = Quarantine::delete( $id, $reason );
		}
		if ( ! $result['ok'] ) {
			\WP_CLI::error( $result['message'] );
		}
		\WP_CLI::success( $result['message'] );
	}

	/**
	 * Print a summary of a finished scan.
	 *
	 * @param int $scan_id Scan id.
	 */
	private function print_scan_summary( int $scan_id ): void {
		$scan = Scans_Repo::get( $scan_id );
		if ( ! $scan ) {
			return;
		}
		$counts = Findings_Repo::open_counts();
		\WP_CLI::log( sprintf( 'Status:        %s', (string) $scan->status ) );
		\WP_CLI::log( sprintf( 'Files:         %d (changed: %d, analysed: %d, skipped: %d)', (int) $scan->files_total, (int) $scan->files_changed, (int) $scan->files_analyzed, (int) $scan->files_skipped ) );
		\WP_CLI::log( sprintf( 'New findings:  %d', (int) $scan->findings_new ) );
		\WP_CLI::log( sprintf( 'Open:          %d critical, %d high, %d medium, %d low, %d informational', $counts['critical'], $counts['high'], $counts['medium'], $counts['low'], $counts['info'] ) );
		\WP_CLI::log( sprintf( 'Score:         %s', null === $scan->score ? 'n/a' : (string) (int) $scan->score ) );
		\WP_CLI::log( sprintf( 'Duration:      %.1f s, peak memory %.1f MB', (int) $scan->duration_ms / 1000, (int) $scan->peak_memory / 1048576 ) );
		if ( ! empty( $scan->incomplete ) ) {
			foreach ( (array) json_decode( (string) $scan->incomplete, true ) as $reason ) {
				\WP_CLI::warning( 'Incomplete scan: ' . Scan_Runner::reason_text( (array) $reason ) );
			}
		}
		if ( 'failed' === $scan->status ) {
			\WP_CLI::error( 'The scan failed.' );
		}
		\WP_CLI::success( 'Scan finished.' );
	}
}
