<?php
/**
 * File history detail: metadata and line diff for critical files.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\History_Data;
use NalO\SentinelWatch\Admin\Ui;

defined( 'ABSPATH' ) || exit;

$sntw_back  = Admin::url( Admin::PAGE_HISTORY );
$sntw_event = $sntw['event'];
if ( ! $sntw_event ) {
	Ui::out( Ui::header( __( 'Change not found', 'sentinel-watch' ) ) );
	echo '<p><a href="' . esc_url( $sntw_back ) . '">' . esc_html__( '← Back to file history', 'sentinel-watch' ) . '</a></p>';
	return;
}
$sntw_labels = History_Data::event_labels();

Ui::out( Ui::header( (string) $sntw_event->path, $sntw_labels[ $sntw_event->event ] ?? (string) $sntw_event->event ) );
?>
<p><a href="<?php echo esc_url( $sntw_back ); ?>"><?php esc_html_e( '← Back to file history', 'sentinel-watch' ); ?></a></p>

<div class="sntw-detail-grid">
	<div class="sntw-detail-main">
		<section class="sntw-card">
			<h2 class="sntw-card-title"><?php esc_html_e( 'Changed lines', 'sentinel-watch' ); ?></h2>
			<?php if ( $sntw['has_diff'] ) : ?>
				<?php $sntw_counts = $sntw['counts']; ?>
				<ul class="sntw-diff-summary">
					<li class="sntw-diff-add-label">
						<?php
						/* translators: %d: number of lines. */
						echo esc_html( sprintf( _n( '%d line added', '%d lines added', (int) $sntw_counts['added'], 'sentinel-watch' ), (int) $sntw_counts['added'] ) );
						?>
					</li>
					<li class="sntw-diff-del-label">
						<?php
						/* translators: %d: number of lines. */
						echo esc_html( sprintf( _n( '%d line removed', '%d lines removed', (int) $sntw_counts['removed'], 'sentinel-watch' ), (int) $sntw_counts['removed'] ) );
						?>
					</li>
					<li class="sntw-diff-chg-label">
						<?php
						/* translators: %d: number of lines. */
						echo esc_html( sprintf( _n( '%d line changed', '%d lines changed', (int) $sntw_counts['changed'], 'sentinel-watch' ), (int) $sntw_counts['changed'] ) );
						?>
					</li>
				</ul>
				<?php if ( ! $sntw['hunks'] ) : ?>
					<p class="sntw-muted"><?php esc_html_e( 'The stored versions have the same text (secrets hidden), so no lines differ.', 'sentinel-watch' ); ?></p>
				<?php endif; ?>
				<?php foreach ( $sntw['hunks'] as $sntw_hunk ) : ?>
					<div class="sntw-diff" role="table" aria-label="<?php esc_attr_e( 'Line differences', 'sentinel-watch' ); ?>">
						<?php foreach ( $sntw_hunk as $sntw_op ) : ?>
							<?php
							$sntw_class = array(
								'+' => 'add',
								'-' => 'del',
								' ' => 'ctx',
							)[ $sntw_op['type'] ];
							$sntw_sr    = array(
								'+' => __( 'added', 'sentinel-watch' ),
								'-' => __( 'removed', 'sentinel-watch' ),
								' ' => __( 'unchanged', 'sentinel-watch' ),
							)[ $sntw_op['type'] ];
							?>
							<div class="sntw-diff-line sntw-diff-<?php echo esc_attr( $sntw_class ); ?>" role="row">
								<span class="sntw-diff-num" role="cell"><?php echo null === $sntw_op['old'] ? '' : esc_html( (string) $sntw_op['old'] ); ?></span>
								<span class="sntw-diff-num" role="cell"><?php echo null === $sntw_op['new'] ? '' : esc_html( (string) $sntw_op['new'] ); ?></span>
								<span class="sntw-diff-sign" role="cell" aria-hidden="true"><?php echo esc_html( $sntw_op['type'] ); ?></span>
								<span class="sntw-diff-text" role="cell"><span class="screen-reader-text"><?php echo esc_html( $sntw_sr ); ?>: </span><?php echo esc_html( $sntw_op['text'] ); ?></span>
							</div>
						<?php endforeach; ?>
					</div>
				<?php endforeach; ?>
			<?php elseif ( $sntw['diffable'] ) : ?>
				<p class="sntw-muted"><?php esc_html_e( 'This is a critical file, but one of the two versions was not stored (for example because it was larger than 512 KB, or because the change happened before the first scan). Only the metadata is shown.', 'sentinel-watch' ); ?></p>
			<?php else : ?>
				<p class="sntw-muted"><?php esc_html_e( 'File contents are only kept for critical files (.htaccess, wp-config.php, .user.ini, php.ini, the root index.php and functions.php of the active theme). For this file only the metadata is shown.', 'sentinel-watch' ); ?></p>
			<?php endif; ?>
		</section>
	</div>
	<aside class="sntw-detail-side">
		<section class="sntw-card">
			<h2 class="sntw-card-title"><?php esc_html_e( 'Facts', 'sentinel-watch' ); ?></h2>
			<dl class="sntw-facts">
				<dt><?php esc_html_e( 'Detected', 'sentinel-watch' ); ?></dt>
				<dd><?php echo esc_html( Ui::date( (string) $sntw_event->created_at ) ); ?></dd>
				<dt><?php esc_html_e( 'Old SHA-256', 'sentinel-watch' ); ?></dt>
				<dd><code class="sntw-hash"><?php echo esc_html( $sntw_event->old_sha256 ? (string) $sntw_event->old_sha256 : '—' ); ?></code></dd>
				<dt><?php esc_html_e( 'New SHA-256', 'sentinel-watch' ); ?></dt>
				<dd><code class="sntw-hash"><?php echo esc_html( $sntw_event->new_sha256 ? (string) $sntw_event->new_sha256 : '—' ); ?></code></dd>
				<dt><?php esc_html_e( 'Size', 'sentinel-watch' ); ?></dt>
				<dd><?php echo esc_html( ( null === $sntw_event->old_size ? '—' : size_format( (int) $sntw_event->old_size ) ) . ' → ' . ( null === $sntw_event->new_size ? '—' : size_format( (int) $sntw_event->new_size ) ) ); ?></dd>
				<?php if ( $sntw['file'] ) : ?>
					<dt><?php esc_html_e( 'First seen', 'sentinel-watch' ); ?></dt>
					<dd><?php echo esc_html( Ui::date( (string) $sntw['file']->first_seen ) ); ?></dd>
					<dt><?php esc_html_e( 'Last checked', 'sentinel-watch' ); ?></dt>
					<dd><?php echo esc_html( Ui::date( (string) $sntw['file']->last_seen ) ); ?></dd>
					<dt><?php esc_html_e( 'Last modified (file date)', 'sentinel-watch' ); ?></dt>
					<dd><?php echo $sntw['file']->mtime ? esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $sntw['file']->mtime ) ) : '—'; ?></dd>
				<?php endif; ?>
			</dl>
			<p><a href="
			<?php
			echo esc_url(
				Admin::url(
					Admin::PAGE_FINDINGS,
					array(
						's'      => (string) $sntw_event->path,
						'status' => 'all',
					)
				)
			);
			?>
			"><?php esc_html_e( 'Findings for this file', 'sentinel-watch' ); ?></a></p>
		</section>
		<?php if ( count( $sntw['timeline'] ) > 1 ) : ?>
			<section class="sntw-card">
				<h2 class="sntw-card-title"><?php esc_html_e( 'Earlier changes', 'sentinel-watch' ); ?></h2>
				<ul class="sntw-log">
					<?php foreach ( $sntw['timeline'] as $sntw_item ) : ?>
						<li>
							<?php if ( (int) $sntw_item->id === (int) $sntw_event->id ) : ?>
								<strong><?php echo esc_html( ( $sntw_labels[ $sntw_item->event ] ?? $sntw_item->event ) . ' · ' . Ui::date( (string) $sntw_item->created_at ) ); ?></strong>
							<?php else : ?>
								<a href="<?php echo esc_url( Admin::url( Admin::PAGE_HISTORY, array( 'event' => (int) $sntw_item->id ) ) ); ?>"><?php echo esc_html( ( $sntw_labels[ $sntw_item->event ] ?? $sntw_item->event ) . ' · ' . Ui::date( (string) $sntw_item->created_at ) ); ?></a>
							<?php endif; ?>
						</li>
					<?php endforeach; ?>
				</ul>
			</section>
		<?php endif; ?>
	</aside>
</div>
