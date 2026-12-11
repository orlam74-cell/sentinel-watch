<?php
/**
 * File history list view.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\History_Data;
use NalO\SentinelWatch\Admin\Ui;

defined( 'ABSPATH' ) || exit;

$sntw_labels = History_Data::event_labels();
$sntw_icons  = array(
	'added'    => 'file',
	'modified' => 'code',
	'deleted'  => 'critical',
	'updated'  => 'refresh',
);

Ui::out( Ui::header( __( 'File history', 'sentinel-watch' ), __( 'Files that were added, changed or removed between scans. For critical files you can see exactly which lines changed.', 'sentinel-watch' ) ) );
?>
<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" class="sntw-card sntw-filters" role="search" aria-label="<?php esc_attr_e( 'Filter file history', 'sentinel-watch' ); ?>">
	<input type="hidden" name="page" value="<?php echo esc_attr( Admin::PAGE_HISTORY ); ?>">
	<div class="sntw-filter">
		<label for="sntw-h-event"><?php esc_html_e( 'Change', 'sentinel-watch' ); ?></label>
		<select id="sntw-h-event" name="event_type">
			<option value=""><?php esc_html_e( 'All changes', 'sentinel-watch' ); ?></option>
			<?php foreach ( $sntw_labels as $sntw_value => $sntw_label ) : ?>
				<option value="<?php echo esc_attr( $sntw_value ); ?>" <?php selected( $sntw['event'], $sntw_value ); ?>><?php echo esc_html( $sntw_label ); ?></option>
			<?php endforeach; ?>
		</select>
	</div>
	<div class="sntw-filter">
		<label for="sntw-h-scan"><?php esc_html_e( 'Scan', 'sentinel-watch' ); ?></label>
		<select id="sntw-h-scan" name="scan">
			<option value=""><?php esc_html_e( 'All scans', 'sentinel-watch' ); ?></option>
			<?php foreach ( $sntw['scans'] as $sntw_scan ) : ?>
				<option value="<?php echo esc_attr( (string) $sntw_scan->id ); ?>" <?php selected( (int) $sntw['scan_id'], (int) $sntw_scan->id ); ?>><?php echo esc_html( Ui::date( (string) $sntw_scan->started_at ) ); ?></option>
			<?php endforeach; ?>
		</select>
	</div>
	<div class="sntw-filter sntw-filter-grow">
		<label for="sntw-h-s"><?php esc_html_e( 'Path contains', 'sentinel-watch' ); ?></label>
		<input type="search" id="sntw-h-s" name="s" value="<?php echo esc_attr( (string) $sntw['search'] ); ?>">
	</div>
	<div class="sntw-filter sntw-filter-actions">
		<button type="submit" class="button"><?php esc_html_e( 'Filter', 'sentinel-watch' ); ?></button>
		<a class="button-link" href="<?php echo esc_url( Admin::url( Admin::PAGE_HISTORY ) ); ?>"><?php esc_html_e( 'Reset', 'sentinel-watch' ); ?></a>
	</div>
</form>

<section class="sntw-card">
	<p class="sntw-count">
		<?php
		/* translators: %s: number of changes. */
		printf( esc_html( _n( '%s change', '%s changes', (int) $sntw['total'], 'sentinel-watch' ) ), esc_html( number_format_i18n( (int) $sntw['total'] ) ) );
		?>
	</p>
	<?php if ( ! $sntw['rows'] ) : ?>
		<div class="sntw-empty">
			<?php Ui::out( Ui::icon( 'history' ) ); ?>
			<p><?php esc_html_e( 'No changes recorded. Changes appear from the second scan onwards.', 'sentinel-watch' ); ?></p>
		</div>
	<?php else : ?>
		<div class="sntw-table-wrap">
			<table class="sntw-table">
				<thead>
					<tr>
						<th scope="col"><?php esc_html_e( 'Change', 'sentinel-watch' ); ?></th>
						<th scope="col"><?php esc_html_e( 'File', 'sentinel-watch' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Detected', 'sentinel-watch' ); ?></th>
						<th scope="col" class="num"><?php esc_html_e( 'Size', 'sentinel-watch' ); ?></th>
						<th scope="col"><span class="screen-reader-text"><?php esc_html_e( 'Details', 'sentinel-watch' ); ?></span></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $sntw['rows'] as $sntw_event ) : ?>
						<tr>
							<td><span class="sntw-event sntw-event-<?php echo esc_attr( (string) $sntw_event->event ); ?>"><?php Ui::out( Ui::icon( $sntw_icons[ $sntw_event->event ] ?? 'file' ) ); ?><span><?php echo esc_html( $sntw_labels[ $sntw_event->event ] ?? $sntw_event->event ); ?></span></span></td>
							<td class="sntw-path"><code><?php echo esc_html( (string) $sntw_event->path ); ?></code></td>
							<td><?php echo esc_html( Ui::date( (string) $sntw_event->created_at ) ); ?></td>
							<td class="num">
								<?php
								$sntw_old = null === $sntw_event->old_size ? '—' : size_format( (int) $sntw_event->old_size );
								$sntw_new = null === $sntw_event->new_size ? '—' : size_format( (int) $sntw_event->new_size );
								echo esc_html( $sntw_old . ' → ' . $sntw_new );
								?>
							</td>
							<td><a class="button button-small" href="<?php echo esc_url( Admin::url( Admin::PAGE_HISTORY, array( 'event' => (int) $sntw_event->id ) ) ); ?>"><?php esc_html_e( 'Details', 'sentinel-watch' ); ?><span class="screen-reader-text">: <?php echo esc_html( (string) $sntw_event->path ); ?></span></a></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</div>
		<?php
		Ui::out(
			Ui::pagination(
				(int) $sntw['total'],
				History_Data::PER_PAGE,
				(int) $sntw['paged'],
				array_filter(
					array(
						'page'       => Admin::PAGE_HISTORY,
						'event_type' => (string) $sntw['event'],
						's'          => (string) $sntw['search'],
						'scan'       => $sntw['scan_id'] ? (string) $sntw['scan_id'] : '',
					)
				)
			)
		);
		?>
	<?php endif; ?>
</section>
