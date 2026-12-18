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
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Quarantine;
use NalO\SentinelWatch\Core\Redactor;
use NalO\SentinelWatch\Core\Repair;
use NalO\SentinelWatch\Core\Scan_Runner;
use NalO\SentinelWatch\Core\Score;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Detection\Rules;
use NalO\SentinelWatch\Storage\Component_Report;
use NalO\SentinelWatch\Storage\Files_Repo;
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
			// The product is called NalO Shield since 0.5.0; the old command stays for scripts.
			\WP_CLI::add_command( 'nalo-shield', self::class );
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
			'score'              => $latest ? Score::calculate( Findings_Repo::score_counts() ) : 'n/a',
			'open_critical'      => (int) $counts[ Severity::CRITICAL ],
			'open_high'          => (int) $counts[ Severity::HIGH ],
			'open_medium'        => (int) $counts[ Severity::MEDIUM ],
			'open_low'           => (int) $counts[ Severity::LOW ],
			'open_informational' => (int) $counts[ Severity::INFO ],
			'baseline'           => $baseline ? sprintf( 'locked %s UTC, %d files', $baseline['locked_at'], (int) $baseline['files'] ) : 'not locked',
		);
		if ( $latest && ! empty( $latest->incomplete ) ) {
			$reasons = array();
			$notes   = array();
			foreach ( (array) json_decode( (string) $latest->incomplete, true ) as $reason ) {
				if ( ! empty( $reason['info'] ) ) {
					$notes[] = Scan_Runner::reason_text( (array) $reason );
				} else {
					$reasons[] = Scan_Runner::reason_text( (array) $reason );
				}
			}
			if ( array_filter( $reasons ) ) {
				$data['incomplete'] = implode( ' ', array_filter( $reasons ) );
			}
			if ( array_filter( $notes ) ) {
				$data['scan_notes'] = implode( ' ', array_filter( $notes ) );
			}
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
	 * : active (needs review, default), trusted, ignored, quarantined (in quarantine), resolved or all.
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
	 *   - add-folder
	 *   - restore-folder
	 *   - delete-folder
	 * ---
	 *
	 * [<id>...]
	 * : One or more finding ids for add; quarantine ids for restore and delete; a plugin or theme folder for add-folder; a group id (from list) for restore-folder and delete-folder.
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
	 *     wp sentinel-watch quarantine add 42 43 57 --yes
	 *     wp sentinel-watch quarantine restore 3
	 *     wp sentinel-watch quarantine delete 3 --yes
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function quarantine( array $args, array $assoc_args ): void {
		$action = $args[0] ?? 'list';
		$reason = sanitize_textarea_field( (string) ( $assoc_args['reason'] ?? '' ) );
		if ( 'list' === $action ) {
			$rows = array();
			foreach ( Quarantine::all() as $row ) {
				$rows[] = array(
					'id'      => (int) $row->id,
					'path'    => (string) $row->path,
					'group'   => (string) $row->group_id,
					'status'  => (string) $row->status,
					'size'    => (int) $row->size,
					'sha256'  => (string) $row->sha256,
					'created' => (string) $row->created_at,
				);
			}
			\WP_CLI\Utils\format_items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'id', 'path', 'group', 'status', 'size', 'sha256', 'created' ) );
			return;
		}
		if ( in_array( $action, array( 'add-folder', 'restore-folder', 'delete-folder' ), true ) ) {
			$target = (string) ( $args[1] ?? '' );
			if ( '' === $target ) {
				\WP_CLI::error( 'add-folder needs a plugin or theme folder; restore-folder and delete-folder need a group id from `quarantine list`.' );
			}
			if ( 'add-folder' === $action ) {
				$refusal = Quarantine::folder_refusal( $target );
				if ( '' !== $refusal ) {
					\WP_CLI::error( $refusal );
				}
				\WP_CLI::confirm( sprintf( 'Move the whole folder %s to quarantine? It is taken off the website and can be put back later.', $target ), $assoc_args );
				$result = Quarantine::place_folder( $target, $reason );
			} elseif ( 'restore-folder' === $action ) {
				$result = Quarantine::restore_group( sanitize_key( $target ), $reason );
			} else {
				\WP_CLI::confirm( 'Delete the quarantine copy of this plugin or theme permanently? It cannot be put back afterwards.', $assoc_args );
				$result = Quarantine::delete_group( sanitize_key( $target ), $reason );
			}
			$result['ok'] ? \WP_CLI::success( $result['message'] ) : \WP_CLI::error( $result['message'] );
			return;
		}
		$ids = array_values( array_unique( array_filter( array_map( 'absint', array_slice( $args, 1 ) ) ) ) );
		if ( ! $ids ) {
			\WP_CLI::error( 'Give an id.' );
		}

		// Work out what each id points at before asking anything.
		$targets = array();
		foreach ( $ids as $id ) {
			if ( 'add' === $action ) {
				$finding = Findings_Repo::get( $id );
				if ( ! $finding ) {
					\WP_CLI::error( sprintf( 'Finding %d not found.', $id ) );
				}
				$path = (string) $finding->path;
				if ( isset( $targets[ $path ] ) ) {
					continue; // Several findings can point at one file.
				}
				$refusal = Quarantine::refusal( $path );
				if ( '' !== $refusal ) {
					\WP_CLI::error( $path . ': ' . $refusal );
				}
				$targets[ $path ] = $id;
			} else {
				$row               = Quarantine::get( $id );
				$label             = $row ? (string) $row->path . ' #' . $id : '#' . $id;
				$targets[ $label ] = $id;
			}
		}

		$names = implode( ', ', array_keys( $targets ) );
		if ( 'add' === $action ) {
			\WP_CLI::confirm( sprintf( 'Move %s to quarantine? It is removed from the website and can be restored later.', $names ), $assoc_args );
		} elseif ( 'delete' === $action ) {
			\WP_CLI::confirm( sprintf( 'Delete the quarantine copy of %s permanently? It cannot be restored afterwards.', $names ), $assoc_args );
		}

		$failed = 0;
		foreach ( $targets as $label => $id ) {
			if ( 'add' === $action ) {
				$result = Quarantine::place( (string) $label, $reason );
			} elseif ( 'restore' === $action ) {
				$result = Quarantine::restore( $id, $reason );
			} else {
				$result = Quarantine::delete( $id, $reason );
			}
			if ( $result['ok'] ) {
				\WP_CLI::success( $result['message'] );
			} else {
				++$failed;
				\WP_CLI::warning( $label . ': ' . $result['message'] );
			}
		}
		if ( $failed ) {
			\WP_CLI::error( sprintf( '%1$d of %2$d failed.', $failed, count( $targets ) ) );
		}
	}

	/**
	 * Known vulnerabilities: update the data from OSV.dev, show its status, or list what affects
	 * this site now (plugins, themes, WordPress and PHP).
	 *
	 * ## OPTIONS
	 *
	 * [<action>]
	 * : update, status or list (default).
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
	 *     wp sentinel-watch vulns update
	 *     wp sentinel-watch vulns
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function vulns( array $args, array $assoc_args ): void {
		$action = $args[0] ?? 'list';
		if ( 'update' === $action ) {
			$result = \NalO\SentinelWatch\Core\Vuln_Feed::run(
				null,
				static function ( string $line ): void {
					\WP_CLI::log( $line );
				}
			);
			if ( ! $result['ok'] ) {
				\WP_CLI::error( $result['message'] );
			}
			\WP_CLI::success( $result['message'] );
			return;
		}
		if ( 'status' === $action ) {
			$state = \NalO\SentinelWatch\Core\Vuln_Feed::state();
			\WP_CLI::log( \NalO\SentinelWatch\Core\Vuln_Feed::status_text() );
			\WP_CLI::log( 'Source: ' . \NalO\SentinelWatch\Core\Vuln_Feed::BASE_URL . ' (newest entry ' . ( '' !== $state['modified'] ? $state['modified'] : '-' ) . ')' );
			$php = \NalO\SentinelWatch\Core\Php_Check::release_info();
			\WP_CLI::log( sprintf( 'PHP %1$s: newest in branch %2$s, supported: %3$s (source %4$s)', \NalO\SentinelWatch\Core\Php_Check::running(), '' !== $php['latest'] ? $php['latest'] : '?', null === $php['supported'] ? '?' : ( $php['supported'] ? 'yes' : 'no' ), '' !== $php['source'] ? $php['source'] : '-' ) );
			return;
		}
		if ( 'list' !== $action ) {
			\WP_CLI::error( 'Unknown action. Use update, status or list.' );
		}
		if ( 0 === \NalO\SentinelWatch\Core\Vuln_Feed::generation() ) {
			\WP_CLI::warning( 'No vulnerability data yet: run wp sentinel-watch vulns update.' );
		}
		$rows = array();
		foreach ( \NalO\SentinelWatch\Scanners\Vulns_Scanner::installed() as $component ) {
			$finding = \NalO\SentinelWatch\Scanners\Vulns_Scanner::finding_for( $component );
			if ( ! $finding ) {
				continue;
			}
			foreach ( (array) $finding->context['vulns'] as $v ) {
				$rows[] = array(
					'component' => $component['type'] . ':' . $component['slug'],
					'version'   => $component['version'],
					'id'        => '' !== $v['id'] ? $v['id'] : 'wordpress.org',
					'cvss'      => null === $v['cvss'] ? '' : number_format( (float) $v['cvss'], 1 ),
					'severity'  => (string) $v['severity'],
					'fix'       => \NalO\SentinelWatch\Scanners\Vulns_Scanner::fix_text( $v ),
					'title'     => (string) $v['title'],
				);
			}
		}
		foreach ( \NalO\SentinelWatch\Core\Php_Check::findings( 'vulns' ) as $finding ) {
			$rows[] = array(
				'component' => 'php',
				'version'   => \NalO\SentinelWatch\Core\Php_Check::running(),
				'id'        => $finding->rule_id,
				'cvss'      => '',
				'severity'  => $finding->severity,
				'fix'       => (string) ( $finding->context['latest'] ?? '' ),
				'title'     => str_replace( "\n", ' ', $finding->evidence ),
			);
		}
		if ( ! $rows ) {
			\WP_CLI::success( 'No known vulnerabilities in the installed plugins, themes, WordPress or PHP.' );
			return;
		}
		\WP_CLI\Utils\format_items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'component', 'version', 'id', 'cvss', 'severity', 'fix', 'title' ) );
	}

	/**
	 * Plugins and themes: one verdict per component from the latest scan, or move the files
	 * that are not part of the official version of a plugin to quarantine.
	 *
	 * ## OPTIONS
	 *
	 * [<action>]
	 * : What to do.
	 * ---
	 * default: list
	 * options:
	 *   - list
	 *   - quarantine-added
	 * ---
	 *
	 * [<folder>]
	 * : Plugin folder for quarantine-added, as shown by list (for example wp-content/plugins/akismet).
	 *
	 * [--verdict=<verdict>]
	 * : Only official, modified, unverifiable, cluster or hidden (list).
	 *
	 * [--reason=<reason>]
	 * : Reason stored in the review log (quarantine-added).
	 *
	 * [--yes]
	 * : Do not ask for confirmation.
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
	 *     wp sentinel-watch components
	 *     wp sentinel-watch components list --verdict=modified
	 *     wp sentinel-watch components quarantine-added wp-content/plugins/akismet --yes
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function components( array $args, array $assoc_args ): void {
		$action = $args[0] ?? 'list';
		$report = Component_Report::get();
		if ( ! $report['scan_id'] ) {
			\WP_CLI::error( 'Run a scan first.' );
		}
		if ( 'quarantine-added' === $action ) {
			$prefix = rtrim( (string) ( $args[1] ?? '' ), '/' );
			$item   = $report['items'][ $prefix ] ?? null;
			if ( ! $item || Component_Report::MODIFIED !== $item['verdict'] ) {
				\WP_CLI::error( 'This folder is not a plugin that differs from its official version in the latest scan.' );
			}
			$paths = Files_Repo::paths_with_checksum_under( $prefix, 'extra' );
			$paths = array_values(
				array_filter(
					$paths,
					static function ( $path ) {
						return '' === Quarantine::refusal( $path );
					}
				)
			);
			if ( ! $paths ) {
				\WP_CLI::error( 'No added files that can be moved to quarantine.' );
			}
			\WP_CLI::confirm( sprintf( 'Move %1$d added file(s) of %2$s to quarantine? %3$s', count( $paths ), $prefix, implode( ', ', array_slice( $paths, 0, 10 ) ) ), $assoc_args );
			$reason = sanitize_textarea_field( (string) ( $assoc_args['reason'] ?? '' ) );
			$failed = 0;
			foreach ( $paths as $path ) {
				$result = Quarantine::place( $path, $reason );
				if ( $result['ok'] ) {
					\WP_CLI::success( $result['message'] );
				} else {
					++$failed;
					\WP_CLI::warning( $path . ': ' . $result['message'] );
				}
			}
			if ( $failed ) {
				\WP_CLI::error( sprintf( '%1$d of %2$d failed.', $failed, count( $paths ) ) );
			}
			return;
		}
		$filter = (string) ( $assoc_args['verdict'] ?? '' );
		$labels = Component_Report::verdict_labels();
		$rows   = array();
		foreach ( $report['items'] as $item ) {
			if ( '' !== $filter && ! ( in_array( $filter, array( 'cluster', 'hidden' ), true ) ? ! empty( $item[ $filter ] ) : $item['verdict'] === $filter ) ) {
				continue;
			}
			$rows[] = array(
				'folder'   => (string) $item['prefix'],
				'kind'     => (string) $item['kind'],
				'name'     => (string) $item['name'],
				'version'  => (string) $item['version'],
				'author'   => (string) $item['author'],
				'verdict'  => (string) $item['verdict'],
				'label'    => $labels[ $item['verdict'] ] ?? '',
				'modified' => (int) $item['mismatch'],
				'added'    => (int) $item['extra'],
				'missing'  => (int) $item['missing'],
				'cluster'  => ! empty( $item['cluster'] ) ? 'yes' : 'no',
				'hidden'   => ! empty( $item['hidden'] ) ? 'yes' : 'no',
				'open'     => array_sum( (array) $item['open'] ),
			);
		}
		\WP_CLI\Utils\format_items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'folder', 'kind', 'name', 'version', 'author', 'verdict', 'modified', 'added', 'missing', 'cluster', 'hidden', 'open' ) );
	}

	/**
	 * Repairs that change a configuration file: new salts in wp-config.php or a clean .htaccess.
	 * Also hide-users / show-users: hide usernames from visitors who are not logged in (REST API,
	 * ?author= links, user sitemap). That is a setting; no file changes.
	 * A checked backup is always made first; on a server error afterwards the backup is put back.
	 * Salt values are never printed.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : What to do.
	 * ---
	 * options:
	 *   - salts
	 *   - htaccess
	 *   - backups
	 *   - restore
	 *   - hide-users
	 *   - show-users
	 * ---
	 *
	 * [<id>]
	 * : Backup id for restore.
	 *
	 * [--install=<folder>]
	 * : Nested installation folder (default: the main site).
	 *
	 * [--keep=<blocks>]
	 * : Comma-separated names of plugin blocks to keep in .htaccess (for example LSCACHE). Without it, complete plugin blocks without a finding are kept; give --keep= to keep none.
	 *
	 * [--create]
	 * : Create .htaccess when it does not exist.
	 *
	 * [--dry-run]
	 * : Only show what would change.
	 *
	 * [--reason=<reason>]
	 * : Reason stored in the review log.
	 *
	 * [--yes]
	 * : Do not ask for confirmation.
	 *
	 * [--format=<format>]
	 * : Output format for backups.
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
	 *     wp sentinel-watch repair salts --yes
	 *     wp sentinel-watch repair htaccess --install=staging --keep=LiteSpeed --yes
	 *     wp sentinel-watch repair backups
	 *     wp sentinel-watch repair restore 2 --yes
	 *     wp sentinel-watch repair hide-users --yes
	 *
	 * @param array<int,string>    $args       Positional args.
	 * @param array<string,string> $assoc_args Options.
	 */
	public function repair( array $args, array $assoc_args ): void {
		$action  = $args[0] ?? '';
		$install = Paths::normalize( (string) ( $assoc_args['install'] ?? '' ) );
		$options = array(
			// Without --keep, complete plugin blocks without a finding are kept; --keep= keeps none.
			'keep'   => array_key_exists( 'keep', $assoc_args ) ? array_values( array_filter( array_map( 'trim', explode( ',', (string) $assoc_args['keep'] ) ) ) ) : null,
			'create' => ! empty( $assoc_args['create'] ),
			'reason' => sanitize_textarea_field( (string) ( $assoc_args['reason'] ?? '' ) ),
		);
		if ( 'backups' === $action ) {
			$rows = array();
			foreach ( Repair::all() as $row ) {
				$rows[] = array(
					'id'            => (int) $row->id,
					'kind'          => (string) $row->kind,
					'path'          => (string) $row->path,
					'status'        => (string) $row->status,
					'sha256_before' => (string) $row->sha256_before,
					'sha256_after'  => (string) $row->sha256_after,
					'created'       => (string) $row->created_at,
				);
			}
			\WP_CLI\Utils\format_items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'id', 'kind', 'path', 'status', 'sha256_before', 'sha256_after', 'created' ) );
			return;
		}
		if ( 'hide-users' === $action || 'show-users' === $action ) {
			$on = 'hide-users' === $action;
			\WP_CLI::confirm( $on ? 'Hide usernames from visitors who are not logged in?' : 'Make usernames visible again as in standard WordPress?', $assoc_args );
			$result = \NalO\SentinelWatch\Core\Hardening::set_hide_users( $on, $options['reason'] );
			\WP_CLI::success( $result['message'] );
			return;
		}
		if ( 'restore' === $action ) {
			$id  = absint( $args[1] ?? 0 );
			$row = Repair::get( $id );
			if ( ! $row ) {
				\WP_CLI::error( sprintf( 'Backup %d not found.', $id ) );
			}
			\WP_CLI::confirm( sprintf( 'Put the previous version of %s back?', (string) $row->path ), $assoc_args );
			$result = Repair::restore( $id, $options['reason'] );
			$result['ok'] ? \WP_CLI::success( $result['message'] ) : \WP_CLI::error( $result['message'] );
			return;
		}
		$available = Repair::availability();
		if ( ! $available['ok'] ) {
			\WP_CLI::error( $available['message'] );
		}
		$plan = Repair::preview( $action, $install, $options );
		if ( ! $plan['ok'] ) {
			\WP_CLI::error( (string) $plan['message'] );
		}
		\WP_CLI::log( 'File: ' . $plan['path'] . ' (SHA-256 ' . ( '' !== $plan['sha256'] ? $plan['sha256'] : 'new file' ) . ')' );
		if ( Repair::KIND_SALTS === $action ) {
			foreach ( $plan['keys'] as $key => $how ) {
				\WP_CLI::log( sprintf( '  %-17s %s  (%s)', $key, Redactor::MASK, 'add' === $how ? 'added' : 'new value' ) );
			}
			\WP_CLI::log( 'Everyone logged in to this installation will be logged out.' );
		} else {
			foreach ( $plan['blocks'] as $block ) {
				\WP_CLI::log( sprintf( '  Block "%s" (%d lines): %s', $block['name'], $block['lines'], $block['kept'] ? 'kept' : 'removed' ) );
			}
			foreach ( $plan['diff'] as $op ) {
				if ( ' ' !== $op['type'] ) {
					\WP_CLI::log( $op['type'] . ' ' . $op['text'] );
				}
			}
			if ( $plan['same'] ) {
				\WP_CLI::success( 'The file already contains exactly these rules. Nothing to do.' );
				return;
			}
		}
		if ( ! empty( $assoc_args['dry-run'] ) ) {
			\WP_CLI::success( 'Dry run: nothing was changed.' );
			return;
		}
		\WP_CLI::confirm( sprintf( 'Change %s now? A backup is made first.', (string) $plan['path'] ), $assoc_args );
		$result = Repair::apply( $action, $install, (string) $plan['sha256'], $options );
		$result['ok'] ? \WP_CLI::success( $result['message'] ) : \WP_CLI::error( $result['message'] );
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
				if ( ! empty( $reason['info'] ) ) {
					\WP_CLI::log( 'Note:          ' . Scan_Runner::reason_text( (array) $reason ) );
				} else {
					\WP_CLI::warning( 'Incomplete scan: ' . Scan_Runner::reason_text( (array) $reason ) );
				}
			}
		}
		if ( 'failed' === $scan->status ) {
			\WP_CLI::error( 'The scan failed.' );
		}
		\WP_CLI::success( 'Scan finished.' );
	}
}
