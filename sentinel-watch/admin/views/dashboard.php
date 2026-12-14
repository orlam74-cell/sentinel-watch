<?php
/**
 * Dashboard view.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data from Dashboard_Data::build().
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Core\Severity;

defined( 'ABSPATH' ) || exit;

$sntw_latest   = $sntw['latest'];
$sntw_running  = $sntw['running'];
$sntw_counts   = $sntw['counts'];
$sntw_baseline = $sntw['baseline'];

ob_start();
?>
<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="sntw-inline-form" data-sntw-scan-form>
	<input type="hidden" name="action" value="sntw_start_scan">
	<?php wp_nonce_field( 'sntw_start_scan' ); ?>
	<button type="submit" class="button button-primary sntw-button-primary" <?php disabled( (bool) $sntw_running ); ?> data-sntw-start>
		<?php Ui::out( Ui::icon( 'refresh' ) ); ?>
		<span><?php echo $sntw_running ? esc_html__( 'Scan running…', 'sentinel-watch' ) : esc_html__( 'Start scan', 'sentinel-watch' ); ?></span>
	</button>
</form>
<?php
$sntw_actions = (string) ob_get_clean();

// The header and the form are built from escaped parts only.
echo Ui::header( __( 'Security dashboard', 'sentinel-watch' ), __( 'Read-only checks of files, configuration and the REST API. Scans never change your site; only quarantine actions you confirm do.', 'sentinel-watch' ), $sntw_actions ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
?>

<div class="sntw-progress" data-sntw-progress <?php echo $sntw_running ? '' : 'hidden'; ?> data-scan-id="<?php echo esc_attr( $sntw_running ? (string) $sntw_running->id : '' ); ?>">
	<div class="sntw-progress-head">
		<strong data-sntw-progress-label><?php echo esc_html( $sntw_running ? $sntw['phase_label'] : '' ); ?></strong>
		<span data-sntw-progress-files><?php echo $sntw_running ? esc_html( number_format_i18n( (int) $sntw_running->files_total ) . ' ' . __( 'files', 'sentinel-watch' ) ) : ''; ?></span>
	</div>
	<div class="sntw-progress-bar" role="progressbar" aria-label="<?php esc_attr_e( 'Scan progress', 'sentinel-watch' ); ?>" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" data-sntw-progress-bar><span style="width:0%"></span></div>
	<p class="sntw-muted" data-sntw-progress-note aria-live="polite"><?php esc_html_e( 'You can leave this page; the scan continues in the background via WP-Cron.', 'sentinel-watch' ); ?></p>
</div>

<?php $sntw_recs = $sntw_running ? array() : \NalO\SentinelWatch\Admin\Quick_Actions::recommendations(); ?>
<?php if ( $sntw_recs ) : ?>
<section class="sntw-card sntw-actions" id="sntw-actions" aria-labelledby="sntw-actions-title">
	<h2 class="sntw-card-title" id="sntw-actions-title"><?php Ui::out( Ui::icon( 'critical' ) ); ?> <?php esc_html_e( 'Recommended actions', 'sentinel-watch' ); ?></h2>
	<p>
		<?php
		/* translators: %d: number of items. */
		echo esc_html( sprintf( _n( 'Sentinel Watch found %d thing that is best taken off your website now.', 'Sentinel Watch found %d things that are best taken off your website now.', count( $sntw_recs ), 'sentinel-watch' ), count( $sntw_recs ) ) );
		?>
		<?php esc_html_e( 'Nothing is deleted: everything is kept in quarantine and can be put back with one click.', 'sentinel-watch' ); ?>
	</p>
	<?php
	$sntw_quick_form = array( \NalO\SentinelWatch\Admin\Quick_Actions::class, 'render_form' );
	// Must-use plugins and files in the main folder are never part of "all at once".
	$sntw_bulk_recs = array_values( array_filter( $sntw_recs, static fn( $r ) => empty( $r['single'] ) && empty( $r['repair'] ) ) );
	if ( count( $sntw_bulk_recs ) > 1 ) {
		/* translators: %d: number of items. */
		$sntw_quick_form( array_column( $sntw_bulk_recs, 'key' ), sprintf( __( 'Move all %d to quarantine', 'sentinel-watch' ), count( $sntw_bulk_recs ) ), __( 'Yes, move all to quarantine', 'sentinel-watch' ), true );
	}
	if ( array_filter( $sntw_recs, static fn( $r ) => ! empty( $r['single'] ) ) ) {
		echo '<p class="sntw-muted">' . esc_html__( 'Must-use plugins and files in the main WordPress folder often come from your host. Check those one at a time.', 'sentinel-watch' ) . '</p>';
	}
	?>
	<ul class="sntw-action-list">
		<?php foreach ( $sntw_recs as $sntw_rec ) : ?>
			<li>
				<div>
					<?php Ui::out( Ui::severity_badge( (string) $sntw_rec['severity'] ) ); ?>
					<strong>
					<?php
					if ( $sntw_rec['folder'] ) {
						echo esc_html(
							sprintf(
								/* translators: %s: plugin or theme name. */
								'theme' === $sntw_rec['type'] ? __( 'Theme "%s"', 'sentinel-watch' ) : __( 'Plugin "%s"', 'sentinel-watch' ),
								$sntw_rec['name']
							)
						);
					} else {
						echo esc_html( $sntw_rec['name'] );
					}
					?>
					</strong>
					<span class="sntw-row-meta"><?php echo esc_html( $sntw_rec['why'] ); ?> <code><?php echo esc_html( $sntw_rec['path'] ); ?></code></span>
				</div>
				<?php if ( ! empty( $sntw_rec['repair'] ) ) : ?>
					<?php $sntw_quick_form( array( $sntw_rec['key'] ), __( 'Clean up', 'sentinel-watch' ), __( 'Yes, clean up', 'sentinel-watch' ), false ); ?>
				<?php elseif ( ! empty( $sntw_rec['single'] ) ) : ?>
					<a class="button" href="<?php echo esc_url( \NalO\SentinelWatch\Admin\Admin::url( \NalO\SentinelWatch\Admin\Admin::PAGE_QUAR, array( 'confirm' => (int) $sntw_rec['finding'] ) ) ); ?>"><?php esc_html_e( 'Check and quarantine…', 'sentinel-watch' ); ?></a>
				<?php else : ?>
					<?php $sntw_quick_form( array( $sntw_rec['key'] ), $sntw_rec['folder'] ? __( 'Move to quarantine', 'sentinel-watch' ) : __( 'Move file to quarantine', 'sentinel-watch' ), __( 'Yes, move to quarantine', 'sentinel-watch' ), false ); ?>
				<?php endif; ?>
			</li>
		<?php endforeach; ?>
	</ul>
</section>
<?php endif; ?>

<section class="sntw-grid sntw-grid-hero" aria-label="<?php esc_attr_e( 'Overview', 'sentinel-watch' ); ?>">
	<div class="sntw-card sntw-score-card">
		<h2 class="sntw-card-title"><?php esc_html_e( 'Security Score', 'sentinel-watch' ); ?></h2>
		<div class="sntw-score-body">
			<?php Ui::out( Ui::score_ring( $sntw['score'], $sntw['band'] ) ); ?>
			<div>
				<p class="sntw-band sntw-band-text-<?php echo esc_attr( $sntw['band'] ); ?>">
					<?php Ui::out( Ui::icon( 'good' === $sntw['band'] ? 'ok' : ( 'none' === $sntw['band'] ? 'info' : 'alert' ) ) ); ?>
					<span><?php echo esc_html( Ui::band_label( $sntw['band'] ) ); ?></span>
				</p>
				<?php if ( ! empty( $sntw['scan_notes'] ) && ! $sntw['incomplete'] ) : ?>
					<p class="sntw-muted"><?php echo esc_html( __( 'Scan complete.', 'sentinel-watch' ) . ' ' . implode( ' ', $sntw['scan_notes'] ) ); ?></p>
				<?php endif; ?>
				<?php if ( $sntw['incomplete'] ) : ?>
					<div class="sntw-incomplete">
						<p class="sntw-pill sntw-pill-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?><span><?php esc_html_e( 'Incomplete scan', 'sentinel-watch' ); ?></span></p>
						<ul>
							<?php foreach ( $sntw['incomplete'] as $sntw_reason ) : ?>
								<li><?php echo esc_html( $sntw_reason ); ?></li>
							<?php endforeach; ?>
						</ul>
					</div>
				<?php endif; ?>
				<details class="sntw-details">
					<summary><?php esc_html_e( 'How is the score calculated?', 'sentinel-watch' ); ?></summary>
					<p>
						<?php
						printf(
							/* translators: 1-4: points subtracted for critical, high, medium and low findings. */
							esc_html__( 'Start at 100. Each open finding subtracts points: CRITICAL %1$d, HIGH %2$d, MEDIUM %3$d, LOW %4$d, INFORMATIONAL 0. Findings marked as trusted or ignored do not count. While a CRITICAL finding is open the score is at most 49. The score never goes below 0.', 'sentinel-watch' ),
							(int) $sntw['weights'][ Severity::CRITICAL ],
							(int) $sntw['weights'][ Severity::HIGH ],
							(int) $sntw['weights'][ Severity::MEDIUM ],
							(int) $sntw['weights'][ Severity::LOW ]
						);
						?>
					</p>
				</details>
			</div>
		</div>
	</div>

	<div class="sntw-stats">
		<?php
		$sntw_stats = array(
			array(
				'label' => __( 'Critical', 'sentinel-watch' ),
				'value' => (int) $sntw_counts[ Severity::CRITICAL ],
				'sev'   => Severity::CRITICAL,
				'url'   => Admin::url( Admin::PAGE_FINDINGS, array( 'severity' => Severity::CRITICAL ) ),
			),
			array(
				'label' => __( 'High risk', 'sentinel-watch' ),
				'value' => (int) $sntw_counts[ Severity::HIGH ],
				'sev'   => Severity::HIGH,
				'url'   => Admin::url( Admin::PAGE_FINDINGS, array( 'severity' => Severity::HIGH ) ),
			),
			array(
				'label' => __( 'Warnings', 'sentinel-watch' ),
				'value' => (int) $sntw_counts[ Severity::MEDIUM ] + (int) $sntw_counts[ Severity::LOW ],
				'sev'   => Severity::MEDIUM,
				'url'   => Admin::url( Admin::PAGE_FINDINGS ),
			),
			array(
				'label' => $sntw_baseline ? __( 'Changed since baseline', 'sentinel-watch' ) : __( 'Changed files (last scan)', 'sentinel-watch' ),
				'value' => (int) $sntw['changed'],
				'sev'   => 'neutral',
				'url'   => Admin::url( Admin::PAGE_HISTORY ),
			),
		);
		foreach ( $sntw_stats as $sntw_stat ) :
			$sntw_zero = 0 === $sntw_stat['value'];
			?>
			<a class="sntw-card sntw-stat <?php echo esc_attr( $sntw_zero ? 'sntw-stat-zero' : 'sntw-stat-' . $sntw_stat['sev'] ); ?>" href="<?php echo esc_url( $sntw_stat['url'] ); ?>">
				<span class="sntw-stat-label"><?php echo esc_html( $sntw_stat['label'] ); ?></span>
				<span class="sntw-stat-value"><?php echo esc_html( number_format_i18n( $sntw_stat['value'] ) ); ?></span>
				<span class="sntw-stat-hint">
					<?php
					if ( 'neutral' === $sntw_stat['sev'] ) {
						Ui::out( Ui::icon( 'history' ) );
						echo '<span>' . esc_html__( 'View history', 'sentinel-watch' ) . '</span>';
					} elseif ( $sntw_zero ) {
						Ui::out( Ui::icon( 'ok' ) );
						echo '<span>' . esc_html__( 'Nothing open', 'sentinel-watch' ) . '</span>';
					} else {
						Ui::out( Ui::icon( Ui::severity_icon( $sntw_stat['sev'] ) ) );
						echo '<span>' . esc_html__( 'Review needed', 'sentinel-watch' ) . '</span>';
					}
					?>
				</span>
			</a>
		<?php endforeach; ?>

		<div class="sntw-card sntw-stat sntw-stat-wide">
			<span class="sntw-stat-label"><?php esc_html_e( 'Last scan', 'sentinel-watch' ); ?></span>
			<?php if ( $sntw_latest ) : ?>
				<span class="sntw-stat-value sntw-stat-value-small"><?php echo esc_html( Ui::ago( $sntw_latest->finished_at ) ); ?></span>
				<span class="sntw-stat-hint">
					<?php Ui::out( Ui::icon( 'clock' ) ); ?>
					<span>
						<?php
						printf(
							/* translators: 1: date, 2: number of files, 3: duration. */
							esc_html__( '%1$s · %2$s files · %3$s', 'sentinel-watch' ),
							esc_html( Ui::date( $sntw_latest->finished_at ) ),
							esc_html( number_format_i18n( (int) $sntw_latest->files_total ) ),
							esc_html( Ui::duration( (int) $sntw_latest->duration_ms ) )
						);
						?>
					</span>
				</span>
			<?php else : ?>
				<span class="sntw-stat-value sntw-stat-value-small"><?php esc_html_e( 'Never', 'sentinel-watch' ); ?></span>
				<span class="sntw-stat-hint"><?php Ui::out( Ui::icon( 'info' ) ); ?><span><?php esc_html_e( 'Start your first scan to see results.', 'sentinel-watch' ); ?></span></span>
			<?php endif; ?>
		</div>
	</div>
</section>

<section class="sntw-card sntw-baseline <?php echo esc_attr( $sntw_baseline ? 'is-locked' : 'is-open' ); ?>" aria-labelledby="sntw-baseline-title">
	<div class="sntw-baseline-head">
		<?php Ui::out( Ui::icon( $sntw_baseline ? 'lock' : 'unlock', 'sntw-baseline-icon' ) ); ?>
		<div>
			<h2 class="sntw-card-title" id="sntw-baseline-title"><?php esc_html_e( 'Baseline', 'sentinel-watch' ); ?></h2>
			<?php if ( $sntw_baseline ) : ?>
				<p>
					<?php
					printf(
						/* translators: 1: date, 2: number of files. */
						esc_html__( 'Locked on %1$s with %2$s files. Changes after this moment are reported as new or changed files.', 'sentinel-watch' ),
						esc_html( Ui::date( $sntw_baseline['locked_at'] ) ),
						esc_html( number_format_i18n( (int) $sntw_baseline['files'] ) )
					);
					?>
				</p>
			<?php else : ?>
				<p><?php esc_html_e( 'Not locked yet. The first scan is not treated as clean automatically: review the findings, mark what you trust, then lock the baseline.', 'sentinel-watch' ); ?></p>
			<?php endif; ?>
		</div>
	</div>
	<?php if ( $sntw_latest && ! $sntw_running ) : ?>
		<details class="sntw-details sntw-baseline-form" <?php echo $sntw_baseline ? '' : 'open'; ?>>
			<summary><?php echo $sntw_baseline ? esc_html__( 'Lock the baseline again at the current state', 'sentinel-watch' ) : esc_html__( 'Lock the baseline', 'sentinel-watch' ); ?></summary>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="sntw_lock_baseline">
				<?php wp_nonce_field( 'sntw_lock_baseline' ); ?>
				<p class="sntw-callout <?php echo esc_attr( $sntw['open_total'] ? 'sntw-callout-warning' : 'sntw-callout-ok' ); ?>">
					<?php Ui::out( Ui::icon( $sntw['open_total'] ? 'alert' : 'ok' ) ); ?>
					<span>
						<?php
						if ( $sntw['open_total'] ) {
							printf(
								/* translators: %s: number of open findings. */
								esc_html( _n( '%s finding still needs review. Locking does not mark it as trusted; it stays open.', '%s findings still need review. Locking does not mark them as trusted; they stay open.', (int) $sntw['open_total'], 'sentinel-watch' ) ),
								'<strong>' . esc_html( number_format_i18n( (int) $sntw['open_total'] ) ) . '</strong>'
							);
						} else {
							esc_html_e( 'All findings have been reviewed.', 'sentinel-watch' );
						}
						?>
					</span>
				</p>
				<p>
					<label for="sntw-baseline-reason"><?php esc_html_e( 'Reason (optional, stored in the review log)', 'sentinel-watch' ); ?></label>
					<textarea id="sntw-baseline-reason" name="reason" rows="2" class="large-text"></textarea>
				</p>
				<p>
					<label><input type="checkbox" name="confirm" value="1" required> <?php esc_html_e( 'I have reviewed the files and want to use the current state as the trusted baseline.', 'sentinel-watch' ); ?></label>
				</p>
				<p><button type="submit" class="button button-primary"><?php Ui::out( Ui::icon( 'lock' ) ); ?> <span><?php esc_html_e( 'Lock baseline', 'sentinel-watch' ); ?></span></button></p>
			</form>
		</details>
	<?php endif; ?>
</section>

<section aria-labelledby="sntw-modules-title">
	<h2 class="sntw-section-title" id="sntw-modules-title"><?php esc_html_e( 'Scan modules', 'sentinel-watch' ); ?></h2>
	<div class="sntw-grid sntw-grid-modules">
		<?php foreach ( $sntw['modules'] as $sntw_id => $sntw_module ) : ?>
			<?php
			if ( $sntw_module['error'] ) {
				$sntw_state = 'warning';
				$sntw_text  = __( 'Failed during the last scan', 'sentinel-watch' );
				$sntw_icon  = 'alert';
			} elseif ( ! $sntw_latest ) {
				$sntw_state = 'none';
				$sntw_text  = __( 'Not scanned yet', 'sentinel-watch' );
				$sntw_icon  = 'info';
			} elseif ( $sntw_module['open'] > 0 ) {
				$sntw_state = in_array( $sntw_module['worst'], array( Severity::CRITICAL, Severity::HIGH ), true ) ? 'critical' : 'warning';
				/* translators: 1: number of findings, 2: highest risk. */
				$sntw_text = sprintf( _n( '%1$d to review (highest: %2$s)', '%1$d to review (highest: %2$s)', $sntw_module['open'], 'sentinel-watch' ), $sntw_module['open'], Severity::label( $sntw_module['worst'] ) );
				$sntw_icon = Ui::severity_icon( $sntw_module['worst'] );
			} else {
				$sntw_state = 'good';
				$sntw_text  = $sntw_module['info']
					/* translators: %d: number of informational notices. */
					? sprintf( _n( 'In order · %d notice', 'In order · %d notices', $sntw_module['info'], 'sentinel-watch' ), $sntw_module['info'] )
					: __( 'In order', 'sentinel-watch' );
				$sntw_icon = 'ok';
			}
			?>
			<a class="sntw-card sntw-module sntw-module-<?php echo esc_attr( $sntw_state ); ?>" href="<?php echo esc_url( Admin::url( Admin::PAGE_FINDINGS, array( 'module' => $sntw_id ) ) ); ?>">
				<span class="sntw-module-icon"><?php Ui::out( Ui::icon( $sntw_module['icon'] ) ); ?></span>
				<span class="sntw-module-name"><?php echo esc_html( $sntw_module['label'] ); ?></span>
				<span class="sntw-module-desc"><?php echo esc_html( $sntw_module['description'] ); ?></span>
				<span class="sntw-module-status"><?php Ui::out( Ui::icon( $sntw_icon ) ); ?><span><?php echo esc_html( $sntw_text ); ?></span></span>
			</a>
		<?php endforeach; ?>
	</div>
</section>

<section class="sntw-card" aria-labelledby="sntw-scans-title">
	<h2 class="sntw-card-title" id="sntw-scans-title"><?php esc_html_e( 'Recent scans', 'sentinel-watch' ); ?></h2>
	<?php if ( ! $sntw['recent'] ) : ?>
		<p class="sntw-muted"><?php esc_html_e( 'No scans yet.', 'sentinel-watch' ); ?></p>
	<?php else : ?>
		<div class="sntw-table-wrap">
			<table class="sntw-table">
				<thead>
					<tr>
						<th scope="col"><?php esc_html_e( 'Started', 'sentinel-watch' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Trigger', 'sentinel-watch' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Status', 'sentinel-watch' ); ?></th>
						<th scope="col" class="num"><?php esc_html_e( 'Files', 'sentinel-watch' ); ?></th>
						<th scope="col" class="num"><?php esc_html_e( 'Changed', 'sentinel-watch' ); ?></th>
						<th scope="col" class="num"><?php esc_html_e( 'New findings', 'sentinel-watch' ); ?></th>
						<th scope="col" class="num"><?php esc_html_e( 'Score', 'sentinel-watch' ); ?></th>
						<th scope="col" class="num"><?php esc_html_e( 'Duration', 'sentinel-watch' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php
					$sntw_scan_status = array(
						'running'    => __( 'Running', 'sentinel-watch' ),
						'completed'  => __( 'Completed', 'sentinel-watch' ),
						'incomplete' => __( 'Incomplete', 'sentinel-watch' ),
						'failed'     => __( 'Failed', 'sentinel-watch' ),
					);
					$sntw_triggers    = array(
						'manual' => __( 'Manual', 'sentinel-watch' ),
						'cron'   => __( 'Scheduled', 'sentinel-watch' ),
						'cli'    => __( 'WP-CLI', 'sentinel-watch' ),
					);
					foreach ( $sntw['recent'] as $sntw_scan ) :
						?>
						<tr>
							<td><?php echo esc_html( Ui::date( $sntw_scan->started_at ) ); ?></td>
							<td><?php echo esc_html( $sntw_triggers[ $sntw_scan->trigger_type ] ?? $sntw_scan->trigger_type ); ?></td>
							<td><span class="sntw-scan-status sntw-scan-<?php echo esc_attr( $sntw_scan->status ); ?>"><?php echo esc_html( $sntw_scan_status[ $sntw_scan->status ] ?? $sntw_scan->status ); ?></span></td>
							<td class="num"><?php echo esc_html( number_format_i18n( (int) $sntw_scan->files_total ) ); ?></td>
							<td class="num"><a href="<?php echo esc_url( Admin::url( Admin::PAGE_HISTORY, array( 'scan' => (int) $sntw_scan->id ) ) ); ?>"><?php echo esc_html( number_format_i18n( (int) $sntw_scan->files_changed ) ); ?></a></td>
							<td class="num"><?php echo esc_html( number_format_i18n( (int) $sntw_scan->findings_new ) ); ?></td>
							<td class="num"><?php echo null === $sntw_scan->score ? '—' : esc_html( (string) (int) $sntw_scan->score ); ?></td>
							<td class="num"><?php echo esc_html( Ui::duration( (int) $sntw_scan->duration_ms ) ); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</div>
	<?php endif; ?>
	<p class="sntw-muted">
		<?php
		if ( 'off' === $sntw['settings']['scan_frequency'] ) {
			esc_html_e( 'Scheduled scans are switched off.', 'sentinel-watch' );
		} elseif ( $sntw['next_cron'] ) {
			/* translators: %s: date and time. */
			printf( esc_html__( 'Next scheduled scan: %s (WP-Cron runs when your site gets visits).', 'sentinel-watch' ), esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $sntw['next_cron'] ) ) );
		}
		?>
	</p>
</section>
