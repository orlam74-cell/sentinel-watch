<?php
/**
 * Collects the numbers for the dashboard.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

use NalO\SentinelWatch\Core\Baseline;
use NalO\SentinelWatch\Core\Lock;
use NalO\SentinelWatch\Core\Scan_Runner;
use NalO\SentinelWatch\Core\Score;
use NalO\SentinelWatch\Core\Settings;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Scanners\Registry;
use NalO\SentinelWatch\Storage\Files_Repo;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Scans_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Dashboard data.
 */
final class Dashboard_Data {

	/**
	 * Module card order and icons. Keys are scanner ids.
	 *
	 * @var array<string,string>
	 */
	public const MODULE_ICONS = array(
		'malware'   => 'bug',
		'integrity' => 'file',
		'htaccess'  => 'server',
		'config'    => 'gear',
		'php'       => 'code',
		'rest'      => 'globe',
		'core'      => 'shield',
		'files'     => 'folder',
	);

	/**
	 * Build all dashboard data.
	 *
	 * @return array<string,mixed>
	 */
	public static function build(): array {
		$latest  = Scans_Repo::latest_finished();
		$running = Scans_Repo::running();
		if ( $running && ! Lock::is_active( Lock::SCAN_LOCK ) ) {
			// Interrupted scan; it continues on the next batch.
			$running->stalled = true;
		}
		$counts = Findings_Repo::open_counts();
		$score  = $latest ? Score::calculate( Findings_Repo::score_counts() ) : null;
		$band   = null === $score ? 'none' : Score::band( $score );

		$incomplete = array();
		$scan_notes = array();
		if ( $latest && ! empty( $latest->incomplete ) ) {
			$reasons = json_decode( (string) $latest->incomplete, true );
			foreach ( (array) $reasons as $reason ) {
				$text = Scan_Runner::reason_text( (array) $reason );
				if ( '' === $text ) {
					continue;
				}
				// Notes such as "large image not read" do not make a scan incomplete.
				if ( ! empty( $reason['info'] ) ) {
					$scan_notes[] = $text;
				} else {
					$incomplete[] = $text;
				}
			}
		}

		$by_module = Findings_Repo::open_counts_by_module();
		$errors    = array();
		if ( $latest && ! empty( $latest->state ) ) {
			$state  = json_decode( (string) $latest->state, true );
			$errors = is_array( $state ) && isset( $state['errors'] ) ? (array) $state['errors'] : array();
		}
		$modules = array();
		foreach ( Registry::all() as $id => $scanner ) {
			$module_counts = $by_module[ $id ] ?? array();
			$worst         = '';
			foreach ( Severity::all() as $sev ) {
				if ( ! empty( $module_counts[ $sev ] ) ) {
					$worst = $sev;
					break;
				}
			}
			$modules[ $id ] = array(
				'label'       => $scanner->label(),
				'description' => $scanner->description(),
				'icon'        => self::MODULE_ICONS[ $id ] ?? 'shield',
				'open'        => array_sum( $module_counts ) - (int) ( $module_counts[ Severity::INFO ] ?? 0 ),
				'info'        => (int) ( $module_counts[ Severity::INFO ] ?? 0 ),
				'worst'       => $worst,
				'error'       => isset( $errors[ $id ] ),
			);
		}

		// Order of the cards follows the product brief; extra modules from the filter come last.
		$modules = array_merge( array_intersect_key( array_flip( array_keys( self::MODULE_ICONS ) ), $modules ), $modules );

		$baseline = Baseline::info();
		$changed  = $baseline ? Files_Repo::count_changed_since_baseline() : ( $latest ? (int) $latest->files_changed : 0 );

		return array(
			'latest'      => $latest,
			'running'     => $running,
			'counts'      => $counts,
			'open_total'  => array_sum( $counts ) - (int) $counts[ Severity::INFO ],
			'score'       => $score,
			'band'        => $band,
			'weights'     => Score::weights(),
			'incomplete'  => $incomplete,
			'scan_notes'  => $scan_notes,
			'modules'     => $modules,
			'baseline'    => $baseline,
			'changed'     => $changed,
			'files_live'  => Files_Repo::count_live(),
			'recent'      => Scans_Repo::recent( 8 ),
			'settings'    => Settings::all(),
			'next_cron'   => wp_next_scheduled( \NalO\SentinelWatch\Core\Scheduler::SCAN_EVENT ),
			'phase_label' => $running ? ( Scan_Runner::phase_labels()[ $running->phase ] ?? (string) $running->phase ) : '',
		);
	}
}
