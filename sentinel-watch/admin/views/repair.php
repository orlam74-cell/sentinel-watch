<?php
/**
 * Repair screen: new salts and a clean .htaccess per installation, plus the backups list.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Core\Repair;

defined( 'ABSPATH' ) || exit;

$sntw_labels = array(
	Repair::STATUS_APPLIED     => __( 'Applied', 'sentinel-watch' ),
	Repair::STATUS_ROLLED_BACK => __( 'Undone automatically', 'sentinel-watch' ),
	Repair::STATUS_RESTORED    => __( 'Put back', 'sentinel-watch' ),
);
$sntw_kinds  = array(
	Repair::KIND_SALTS    => __( 'New salts', 'sentinel-watch' ),
	Repair::KIND_HTACCESS => __( 'Clean .htaccess', 'sentinel-watch' ),
);

Ui::out( Ui::header( __( 'Repair', 'sentinel-watch' ), __( 'Two repairs that change a configuration file. A checked backup is always made first, you see what changes before you confirm, and you can put the old version back.', 'sentinel-watch' ) ) );
?>

<?php if ( ! $sntw['availability']['ok'] ) : ?>
	<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php echo esc_html( $sntw['availability']['message'] ); ?></span></p>
<?php endif; ?>

<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'Installations', 'sentinel-watch' ); ?></h2>
	<p class="sntw-muted"><?php esc_html_e( 'New salts log everyone out of that installation, you too. A clean .htaccess keeps only the standard WordPress rules.', 'sentinel-watch' ); ?></p>
	<div class="sntw-table-wrap">
	<table class="sntw-table">
		<caption class="screen-reader-text"><?php esc_html_e( 'Installations', 'sentinel-watch' ); ?></caption>
		<thead>
			<tr>
				<th scope="col"><?php esc_html_e( 'Installation', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Salts', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( '.htaccess', 'sentinel-watch' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php foreach ( $sntw['installs'] as $sntw_i ) : ?>
				<?php $sntw_name = '' === $sntw_i['install'] ? __( 'Main site', 'sentinel-watch' ) : $sntw_i['install'] . '/'; ?>
				<tr>
					<th scope="row"><?php echo esc_html( $sntw_name ); ?></th>
					<td>
						<code><?php echo esc_html( $sntw_i['config'] ); ?></code><br>
						<a class="button" href="
						<?php
						echo esc_url(
							Admin::url(
								Admin::PAGE_REPAIR,
								array(
									'repair'  => Repair::KIND_SALTS,
									'install' => $sntw_i['install'],
								)
							)
						);
						?>
												"><?php esc_html_e( 'New salts…', 'sentinel-watch' ); ?><span class="screen-reader-text">: <?php echo esc_html( $sntw_name ); ?></span></a>
					</td>
					<td>
						<code><?php echo esc_html( $sntw_i['htaccess'] ); ?></code>
						<?php if ( ! $sntw_i['has_ht'] ) : ?>
							<span class="sntw-row-meta"><?php esc_html_e( 'No file', 'sentinel-watch' ); ?></span>
						<?php endif; ?>
						<br>
						<a class="button" href="
						<?php
						echo esc_url(
							Admin::url(
								Admin::PAGE_REPAIR,
								array(
									'repair'  => Repair::KIND_HTACCESS,
									'install' => $sntw_i['install'],
								)
							)
						);
						?>
												"><?php esc_html_e( 'Clean .htaccess…', 'sentinel-watch' ); ?><span class="screen-reader-text">: <?php echo esc_html( $sntw_name ); ?></span></a>
					</td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
	</div>
</section>

<section class="sntw-card" id="sntw-hide-users">
	<h2 class="sntw-card-title"><?php esc_html_e( 'Hide usernames from visitors', 'sentinel-watch' ); ?></h2>
	<?php $sntw_hidden = \NalO\SentinelWatch\Core\Hardening::hide_users(); ?>
	<p>
		<?php Ui::out( Ui::icon( $sntw_hidden ? 'check' : 'info' ) ); ?>
		<strong><?php echo esc_html( $sntw_hidden ? __( 'On: usernames are hidden from visitors.', 'sentinel-watch' ) : __( 'Off: standard WordPress behaviour.', 'sentinel-watch' ) ); ?></strong>
	</p>
	<p class="sntw-muted"><?php esc_html_e( 'For visitors who are not logged in, this removes the user list from the REST API (/wp-json/wp/v2/users), answers ?author=1 links with "not found" and leaves users out of the XML sitemap. Logged-in users, the block editor and author pages with a normal link keep working. No file is changed: switch it off here, or deactivate Sentinel Watch, and everything works as before.', 'sentinel-watch' ); ?></p>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="sntw_hide_users">
		<input type="hidden" name="on" value="<?php echo $sntw_hidden ? '0' : '1'; ?>">
		<?php wp_nonce_field( 'sntw_hide_users' ); ?>
		<p><label><input type="checkbox" name="confirm" value="1" required> <?php echo esc_html( $sntw_hidden ? __( 'I want usernames to be visible again.', 'sentinel-watch' ) : __( 'I understand that visitors can no longer see usernames via these routes.', 'sentinel-watch' ) ); ?></label></p>
		<p><label for="sntw-hide-reason"><?php esc_html_e( 'Reason (optional, stored in the review log)', 'sentinel-watch' ); ?></label><br>
		<input type="text" class="regular-text" id="sntw-hide-reason" name="reason" maxlength="500"></p>
		<p><button type="submit" class="button <?php echo $sntw_hidden ? '' : 'button-primary'; ?>"><?php echo esc_html( $sntw_hidden ? __( 'Make usernames visible again', 'sentinel-watch' ) : __( 'Hide usernames from visitors', 'sentinel-watch' ) ); ?></button></p>
	</form>
</section>

<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'Backups', 'sentinel-watch' ); ?></h2>
	<?php if ( ! $sntw['backups'] ) : ?>
		<p class="sntw-muted"><?php esc_html_e( 'No repairs have been made yet.', 'sentinel-watch' ); ?></p>
	<?php else : ?>
		<p class="sntw-muted"><?php esc_html_e( 'Backups are never deleted automatically. Putting one back only works while the file is still exactly as Sentinel Watch wrote it.', 'sentinel-watch' ); ?></p>
		<div class="sntw-table-wrap">
		<table class="sntw-table">
			<caption class="screen-reader-text"><?php esc_html_e( 'Backups', 'sentinel-watch' ); ?></caption>
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'File', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Repair', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Status', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Date', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'By', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Actions', 'sentinel-watch' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $sntw['backups'] as $sntw_b ) : ?>
					<?php $sntw_user = get_userdata( (int) $sntw_b->user_id ); ?>
					<tr>
						<td class="sntw-path">
							<code><?php echo esc_html( (string) $sntw_b->path ); ?></code>
							<span class="sntw-row-meta"><?php echo esc_html( 'SHA-256 ' . ( '' !== (string) $sntw_b->sha256_before ? substr( (string) $sntw_b->sha256_before, 0, 16 ) . '…' : '-' ) . ' → ' . substr( (string) $sntw_b->sha256_after, 0, 16 ) . '…' ); ?></span>
						</td>
						<td><?php echo esc_html( $sntw_kinds[ $sntw_b->kind ] ?? (string) $sntw_b->kind ); ?></td>
						<td><?php echo esc_html( $sntw_labels[ $sntw_b->status ] ?? (string) $sntw_b->status ); ?></td>
						<td><?php echo esc_html( Ui::date( (string) $sntw_b->created_at ) ); ?></td>
						<td><?php echo esc_html( $sntw_user ? $sntw_user->user_login : '-' ); ?></td>
						<td>
							<?php if ( Repair::STATUS_APPLIED === $sntw_b->status ) : ?>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="sntw-inline-form">
									<input type="hidden" name="action" value="sntw_repair_restore">
									<input type="hidden" name="backup" value="<?php echo esc_attr( (string) $sntw_b->id ); ?>">
									<?php wp_nonce_field( 'sntw_repair_restore' ); ?>
									<button type="submit" class="button"><?php esc_html_e( 'Put old version back', 'sentinel-watch' ); ?><span class="screen-reader-text">: <?php echo esc_html( (string) $sntw_b->path ); ?></span></button>
								</form>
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
