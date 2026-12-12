<?php
/**
 * Quarantine list: restore or delete permanently.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Core\Quarantine;

defined( 'ABSPATH' ) || exit;

$sntw_labels = array(
	Quarantine::STATUS_QUARANTINED => __( 'In quarantine', 'sentinel-watch' ),
	Quarantine::STATUS_RESTORED    => __( 'Restored', 'sentinel-watch' ),
	Quarantine::STATUS_DELETED     => __( 'Deleted permanently', 'sentinel-watch' ),
);

Ui::out( Ui::header( __( 'Quarantine', 'sentinel-watch' ), __( 'Files you moved out of the website. Restore them with one click, or delete the copy permanently.', 'sentinel-watch' ) ) );
?>

<?php if ( ! $sntw['availability']['ok'] ) : ?>
	<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php echo esc_html( $sntw['availability']['message'] ); ?></span></p>
<?php elseif ( $sntw['inside_root'] ) : ?>
	<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php esc_html_e( 'The quarantine folder is inside the website folder, because the folder above it is not writable. It is protected with deny rules and was checked to be unreachable from the web; copies are stored compressed and can never run as PHP.', 'sentinel-watch' ); ?></span></p>
<?php endif; ?>

<?php if ( $sntw['groups'] ) : ?>
<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'Plugins and themes in quarantine', 'sentinel-watch' ); ?></h2>
	<div class="sntw-table-wrap">
	<table class="sntw-table">
		<caption class="screen-reader-text"><?php esc_html_e( 'Plugins and themes in quarantine', 'sentinel-watch' ); ?></caption>
		<thead>
			<tr>
				<th scope="col"><?php esc_html_e( 'Plugin or theme', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Status', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Moved', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'By', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Actions', 'sentinel-watch' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php foreach ( $sntw['groups'] as $sntw_g ) : ?>
				<?php $sntw_user = get_userdata( (int) $sntw_g->user_id ); ?>
				<tr>
					<th scope="row" class="sntw-path">
						<strong><?php echo esc_html( basename( (string) $sntw_g->path ) ); ?></strong>
						<span class="sntw-row-meta"><code><?php echo esc_html( (string) $sntw_g->path ); ?></code></span>
						<span class="sntw-row-meta">
						<?php
						/* translators: 1: number of files, 2: size. */
						echo esc_html( sprintf( _n( '%1$d file · %2$s', '%1$d files · %2$s', (int) $sntw_g->files, 'sentinel-watch' ), (int) $sntw_g->files, size_format( (int) $sntw_g->size, 1 ) ) );
						?>
						</span>
					</th>
					<td><?php echo esc_html( $sntw_labels[ $sntw_g->status ] ?? (string) $sntw_g->status ); ?></td>
					<td><?php echo esc_html( Ui::date( (string) $sntw_g->created_at ) ); ?></td>
					<td><?php echo esc_html( $sntw_user ? $sntw_user->user_login : '-' ); ?></td>
					<td>
						<?php if ( Quarantine::STATUS_QUARANTINED === $sntw_g->status ) : ?>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="sntw-inline-form">
								<input type="hidden" name="action" value="sntw_quarantine_group">
								<input type="hidden" name="group" value="<?php echo esc_attr( (string) $sntw_g->group_id ); ?>">
								<input type="hidden" name="do" value="restore">
								<?php wp_nonce_field( 'sntw_quarantine_group' ); ?>
								<button type="submit" class="button"><?php esc_html_e( 'Put it back', 'sentinel-watch' ); ?><span class="screen-reader-text">: <?php echo esc_html( (string) $sntw_g->path ); ?></span></button>
							</form>
						<?php endif; ?>
						<?php if ( in_array( $sntw_g->status, array( Quarantine::STATUS_QUARANTINED, Quarantine::STATUS_RESTORED ), true ) ) : ?>
							<details class="sntw-details">
								<summary><?php echo esc_html( Quarantine::STATUS_RESTORED === $sntw_g->status ? __( 'Delete copy…', 'sentinel-watch' ) : __( 'Delete permanently…', 'sentinel-watch' ) ); ?></summary>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
									<input type="hidden" name="action" value="sntw_quarantine_group">
									<input type="hidden" name="group" value="<?php echo esc_attr( (string) $sntw_g->group_id ); ?>">
									<input type="hidden" name="do" value="delete">
									<?php wp_nonce_field( 'sntw_quarantine_group' ); ?>
									<p><label><input type="checkbox" name="confirm" value="1" required> <?php esc_html_e( 'Delete this plugin or theme for good. It cannot be put back afterwards.', 'sentinel-watch' ); ?></label></p>
									<p><button type="submit" class="button"><?php esc_html_e( 'Delete permanently', 'sentinel-watch' ); ?><span class="screen-reader-text">: <?php echo esc_html( (string) $sntw_g->path ); ?></span></button></p>
								</form>
							</details>
						<?php else : ?>
							<span class="sntw-muted">—</span>
						<?php endif; ?>
					</td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
	</div>
</section>
<?php endif; ?>

<section class="sntw-card">
	<?php if ( ! $sntw['rows'] && $sntw['groups'] ) : ?>
		<p class="sntw-muted"><?php esc_html_e( 'No single files in quarantine.', 'sentinel-watch' ); ?></p>
	<?php elseif ( ! $sntw['rows'] ) : ?>
		<p class="sntw-muted"><?php esc_html_e( 'No files have been quarantined. Open a finding to move its file here.', 'sentinel-watch' ); ?></p>
	<?php else : ?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" id="sntw-qlist-form" class="sntw-bulk" data-sntw-quarantine-list>
			<input type="hidden" name="action" value="sntw_quarantine_list_bulk">
			<?php wp_nonce_field( 'sntw_quarantine_list_bulk' ); ?>
			<p class="sntw-count" aria-live="polite"></p>
			<label for="sntw-ql-action" class="screen-reader-text"><?php esc_html_e( 'Action for the selected files', 'sentinel-watch' ); ?></label>
			<select id="sntw-ql-action" name="list_action">
				<option value="restore"><?php esc_html_e( 'Restore the selected files', 'sentinel-watch' ); ?></option>
				<option value="delete"><?php esc_html_e( 'Delete the selected copies permanently', 'sentinel-watch' ); ?></option>
			</select>
			<label><input type="checkbox" name="confirm_delete" value="1"> <?php esc_html_e( 'Confirm permanent deletion', 'sentinel-watch' ); ?></label>
			<button type="submit" class="button"><?php esc_html_e( 'Apply', 'sentinel-watch' ); ?></button>
		</form>
		<div class="sntw-table-wrap">
		<table class="sntw-table">
			<caption class="screen-reader-text"><?php esc_html_e( 'Quarantined files', 'sentinel-watch' ); ?></caption>
			<thead>
				<tr>
					<td class="check"><label class="screen-reader-text" for="sntw-q-check-all"><?php esc_html_e( 'Select all', 'sentinel-watch' ); ?></label><input type="checkbox" id="sntw-q-check-all" data-sntw-check-all></td>
					<th scope="col"><?php esc_html_e( 'File', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Status', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Moved', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'By', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Actions', 'sentinel-watch' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $sntw['rows'] as $sntw_q ) : ?>
					<?php $sntw_user = get_userdata( (int) $sntw_q->user_id ); ?>
					<tr>
						<th scope="row" class="check">
							<?php if ( Quarantine::STATUS_DELETED !== $sntw_q->status ) : ?>
								<label class="screen-reader-text" for="sntw-qcb-<?php echo esc_attr( (string) $sntw_q->id ); ?>"><?php echo esc_html( (string) $sntw_q->path ); ?></label>
								<input type="checkbox" id="sntw-qcb-<?php echo esc_attr( (string) $sntw_q->id ); ?>" name="ids[]" value="<?php echo esc_attr( (string) $sntw_q->id ); ?>" form="sntw-qlist-form" data-sntw-check>
							<?php endif; ?>
						</th>
						<td class="sntw-path">
							<code><?php echo esc_html( (string) $sntw_q->path ); ?></code>
							<span class="sntw-row-meta"><?php echo esc_html( size_format( (int) $sntw_q->size, 1 ) . ' · SHA-256 ' . substr( (string) $sntw_q->sha256, 0, 16 ) . '…' ); ?></span>
							<?php if ( '' !== (string) $sntw_q->reason ) : ?>
								<span class="sntw-row-meta">
									<?php
									/* translators: %s: reason. */
									echo esc_html( sprintf( __( 'Reason: %s', 'sentinel-watch' ), (string) $sntw_q->reason ) );
									?>
								</span>
							<?php endif; ?>
						</td>
						<td><?php echo esc_html( $sntw_labels[ $sntw_q->status ] ?? (string) $sntw_q->status ); ?></td>
						<td><?php echo esc_html( Ui::date( (string) $sntw_q->created_at ) ); ?></td>
						<td><?php echo esc_html( $sntw_user ? $sntw_user->user_login : '-' ); ?></td>
						<td>
							<?php if ( Quarantine::STATUS_QUARANTINED === $sntw_q->status ) : ?>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="sntw-inline-form">
									<input type="hidden" name="action" value="sntw_quarantine_restore">
									<input type="hidden" name="id" value="<?php echo esc_attr( (string) $sntw_q->id ); ?>">
									<?php wp_nonce_field( 'sntw_quarantine_restore' ); ?>
									<button type="submit" class="button button-primary"><?php esc_html_e( 'Restore', 'sentinel-watch' ); ?><span class="screen-reader-text">: <?php echo esc_html( (string) $sntw_q->path ); ?></span></button>
								</form>
							<?php endif; ?>
							<?php if ( in_array( $sntw_q->status, array( Quarantine::STATUS_QUARANTINED, Quarantine::STATUS_RESTORED ), true ) ) : ?>
								<details class="sntw-details">
									<summary><?php echo esc_html( Quarantine::STATUS_RESTORED === $sntw_q->status ? __( 'Delete copy…', 'sentinel-watch' ) : __( 'Delete permanently…', 'sentinel-watch' ) ); ?></summary>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
										<input type="hidden" name="action" value="sntw_quarantine_delete">
										<input type="hidden" name="id" value="<?php echo esc_attr( (string) $sntw_q->id ); ?>">
										<?php wp_nonce_field( 'sntw_quarantine_delete' ); ?>
										<p><label><input type="checkbox" name="confirm" value="1" required> <?php esc_html_e( 'Delete the quarantine copy. It cannot be restored afterwards.', 'sentinel-watch' ); ?></label></p>
										<p><button type="submit" class="button"><?php esc_html_e( 'Delete permanently', 'sentinel-watch' ); ?><span class="screen-reader-text">: <?php echo esc_html( (string) $sntw_q->path ); ?></span></button></p>
									</form>
								</details>
							<?php else : ?>
								<span class="sntw-muted">—</span>
							<?php endif; ?>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		</div>
	<?php endif; ?>
</section>
