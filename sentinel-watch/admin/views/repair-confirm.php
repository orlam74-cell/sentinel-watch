<?php
/**
 * Confirmation screen for a repair: what changes, then a confirmation box.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Core\Redactor;
use NalO\SentinelWatch\Core\Repair;

defined( 'ABSPATH' ) || exit;

$sntw_args  = $sntw['args'];
$sntw_plan  = $sntw['plan'];
$sntw_salts = Repair::KIND_SALTS === $sntw_args['kind'];
$sntw_where = '' === $sntw_args['install'] ? __( 'Main site', 'sentinel-watch' ) : $sntw_args['install'] . '/';

Ui::out(
	Ui::header(
		$sntw_salts ? __( 'New salts', 'sentinel-watch' ) : __( 'Clean .htaccess', 'sentinel-watch' ),
		__( 'Check what will happen before you confirm. Nothing changes until you press the button.', 'sentinel-watch' )
	)
);
?>
<p><a href="<?php echo esc_url( Admin::url( Admin::PAGE_REPAIR ) ); ?>"><?php esc_html_e( '← Back to Repair', 'sentinel-watch' ); ?></a></p>

<?php if ( ! $sntw['availability']['ok'] || ! $sntw_plan['ok'] ) : ?>
	<section class="sntw-card">
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php echo esc_html( ! $sntw['availability']['ok'] ? $sntw['availability']['message'] : (string) $sntw_plan['message'] ); ?></span></p>
		<?php if ( ! empty( $sntw_plan['can_create'] ) && $sntw['availability']['ok'] ) : ?>
			<p><a class="button" href="
			<?php
			echo esc_url(
				Admin::url(
					Admin::PAGE_REPAIR,
					array(
						'repair'  => Repair::KIND_HTACCESS,
						'install' => $sntw_args['install'],
						'create'  => 1,
					)
				)
			);
			?>
										"><?php esc_html_e( 'Create the file with the WordPress rules…', 'sentinel-watch' ); ?></a></p>
		<?php endif; ?>
	</section>
	<?php
	return;
endif;
?>

<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'File', 'sentinel-watch' ); ?></h2>
	<dl class="sntw-facts">
		<dt><?php esc_html_e( 'Installation', 'sentinel-watch' ); ?></dt>
		<dd><?php echo esc_html( $sntw_where ); ?></dd>
		<dt><?php esc_html_e( 'Path', 'sentinel-watch' ); ?></dt>
		<dd><code><?php echo esc_html( (string) $sntw_plan['path'] ); ?></code></dd>
		<dt><?php esc_html_e( 'File SHA-256', 'sentinel-watch' ); ?></dt>
		<dd><code class="sntw-hash"><?php echo esc_html( '' !== $sntw_plan['sha256'] ? (string) $sntw_plan['sha256'] : __( 'The file does not exist yet.', 'sentinel-watch' ) ); ?></code></dd>
	</dl>
</section>

<?php if ( $sntw_salts ) : ?>
	<section class="sntw-card">
		<h2 class="sntw-card-title"><?php esc_html_e( 'What changes', 'sentinel-watch' ); ?></h2>
		<div class="sntw-table-wrap">
		<table class="sntw-table">
			<caption class="screen-reader-text"><?php esc_html_e( 'Keys', 'sentinel-watch' ); ?></caption>
			<thead><tr><th scope="col"><?php esc_html_e( 'Key', 'sentinel-watch' ); ?></th><th scope="col"><?php esc_html_e( 'Value', 'sentinel-watch' ); ?></th><th scope="col"><?php esc_html_e( 'Change', 'sentinel-watch' ); ?></th></tr></thead>
			<tbody>
				<?php foreach ( $sntw_plan['keys'] as $sntw_key => $sntw_how ) : ?>
					<tr>
						<th scope="row"><code><?php echo esc_html( $sntw_key ); ?></code></th>
						<td><code><?php echo esc_html( Redactor::MASK ); ?></code></td>
						<td><?php echo esc_html( 'add' === $sntw_how ? __( 'Added (was missing)', 'sentinel-watch' ) : __( 'New random value', 'sentinel-watch' ) ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		</div>
		<ol>
			<li><?php esc_html_e( 'The new values are made on this server with PHP\'s secure random generator. They are never shown, stored or sent anywhere.', 'sentinel-watch' ); ?></li>
			<li><?php esc_html_e( 'Only the values inside these 8 lines change. Sentinel Watch checks that the rest of the file stays exactly the same.', 'sentinel-watch' ); ?></li>
			<li><?php esc_html_e( 'A checked backup of the current file is kept first. Afterwards the front page and the login page are checked; on a server error the backup is put back at once.', 'sentinel-watch' ); ?></li>
		</ol>
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php esc_html_e( 'Everyone who is logged in to this installation is logged out, you too. You go straight to the login page.', 'sentinel-watch' ); ?></span></p>
	</section>
<?php else : ?>
	<section class="sntw-card">
		<h2 class="sntw-card-title"><?php esc_html_e( 'What changes', 'sentinel-watch' ); ?></h2>
		<?php if ( $sntw_plan['blocks'] ) : ?>
			<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
				<input type="hidden" name="page" value="<?php echo esc_attr( Admin::PAGE_REPAIR ); ?>">
				<input type="hidden" name="repair" value="<?php echo esc_attr( Repair::KIND_HTACCESS ); ?>">
				<input type="hidden" name="install" value="<?php echo esc_attr( $sntw_args['install'] ); ?>">
				<?php if ( $sntw_args['create'] ) : ?>
					<input type="hidden" name="create" value="1">
				<?php endif; ?>
				<input type="hidden" name="chosen" value="1">
				<fieldset>
					<legend><?php esc_html_e( 'Blocks written by plugins. Ticked blocks are kept; the plugin writes an unticked block again when you press Save in its settings. Complete blocks without a finding are ticked by default.', 'sentinel-watch' ); ?></legend>
					<?php foreach ( $sntw_plan['blocks'] as $sntw_block ) : ?>
						<label class="sntw-block-option"><input type="checkbox" name="keep[]" value="<?php echo esc_attr( $sntw_block['name'] ); ?>" <?php checked( $sntw_block['kept'] ); ?>> <code># BEGIN <?php echo esc_html( $sntw_block['name'] ); ?></code> (<?php echo esc_html( sprintf( /* translators: %d: number of lines. */ _n( '%d line', '%d lines', (int) $sntw_block['lines'], 'sentinel-watch' ), (int) $sntw_block['lines'] ) ); ?>)<?php echo ! empty( $sntw_block['flagged'] ) ? ' <strong>' . esc_html__( 'contains a line with a finding', 'sentinel-watch' ) . '</strong>' : ''; ?><?php echo \NalO\SentinelWatch\Core\Repair::OWN_REDIRECT_BLOCK === $sntw_block['name'] ? ' ' . esc_html__( '(your own redirect from http to https or www, found outside a block; kept so the site stays on https)', 'sentinel-watch' ) : ''; ?></label><br>
					<?php endforeach; ?>
				</fieldset>
				<p><button type="submit" class="button"><?php esc_html_e( 'Update preview', 'sentinel-watch' ); ?></button></p>
			</form>
		<?php endif; ?>

		<?php if ( $sntw_plan['same'] ) : ?>
			<p class="sntw-muted"><?php esc_html_e( 'The file already contains exactly these rules. Nothing would change.', 'sentinel-watch' ); ?></p>
		<?php else : ?>
			<?php $sntw_flagged = (array) $sntw_plan['flagged']; ?>
			<?php if ( $sntw_flagged ) : ?>
				<p><?php esc_html_e( 'Lines marked "finding" produced a finding in the last scan.', 'sentinel-watch' ); ?></p>
			<?php endif; ?>
			<div class="sntw-diff" role="table" aria-label="<?php esc_attr_e( 'Line differences', 'sentinel-watch' ); ?>">
				<?php foreach ( $sntw_plan['diff'] as $sntw_op ) : ?>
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
					$sntw_hit   = '-' === $sntw_op['type'] && in_array( (int) $sntw_op['old'], $sntw_flagged, true );
					?>
					<div class="sntw-diff-line sntw-diff-<?php echo esc_attr( $sntw_class ); ?>" role="row">
						<span class="sntw-diff-num" role="cell"><?php echo null === $sntw_op['old'] ? '' : esc_html( (string) $sntw_op['old'] ); ?></span>
						<span class="sntw-diff-num" role="cell"><?php echo null === $sntw_op['new'] ? '' : esc_html( (string) $sntw_op['new'] ); ?></span>
						<span class="sntw-diff-sign" role="cell" aria-hidden="true"><?php echo esc_html( $sntw_op['type'] ); ?></span>
						<span class="sntw-diff-text" role="cell"><span class="screen-reader-text"><?php echo esc_html( $sntw_sr ); ?>: </span><?php echo esc_html( $sntw_op['text'] ); ?>
						<?php
						if ( $sntw_hit ) :
							?>
							<strong class="sntw-diff-flag"><?php esc_html_e( 'finding', 'sentinel-watch' ); ?></strong><?php endif; ?></span>
					</div>
				<?php endforeach; ?>
			</div>
		<?php endif; ?>
		<p class="sntw-muted"><?php esc_html_e( 'Only this .htaccess changes. .htaccess files in sub-folders (uploads, plugins) stay as they are; a suspicious one there can be moved to quarantine. After the change the front page and the login page are checked; on a server error the backup is put back at once.', 'sentinel-watch' ); ?></p>
	</section>
<?php endif; ?>

<?php if ( $sntw_salts || ! $sntw_plan['same'] ) : ?>
	<section class="sntw-card">
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="sntw_repair">
			<input type="hidden" name="repair" value="<?php echo esc_attr( $sntw_args['kind'] ); ?>">
			<input type="hidden" name="install" value="<?php echo esc_attr( $sntw_args['install'] ); ?>">
			<input type="hidden" name="sha256" value="<?php echo esc_attr( (string) $sntw_plan['sha256'] ); ?>">
			<?php if ( $sntw_args['create'] ) : ?>
				<input type="hidden" name="create" value="1">
			<?php endif; ?>
			<input type="hidden" name="chosen" value="1">
			<?php foreach ( (array) ( $sntw_plan['keep'] ?? array() ) as $sntw_keep ) : ?>
				<input type="hidden" name="keep[]" value="<?php echo esc_attr( $sntw_keep ); ?>">
			<?php endforeach; ?>
			<?php wp_nonce_field( 'sntw_repair' ); ?>
			<p>
				<label for="sntw-r-reason"><?php esc_html_e( 'Reason (optional, stored in the review log)', 'sentinel-watch' ); ?></label>
				<textarea id="sntw-r-reason" name="reason" rows="2" class="large-text" maxlength="1000"></textarea>
			</p>
			<p><label><input type="checkbox" name="confirm" value="1" required> <?php echo esc_html( $sntw_salts ? __( 'I understand that everyone is logged out of this installation.', 'sentinel-watch' ) : __( 'I understand that all rules except the ones shown above are removed from this .htaccess.', 'sentinel-watch' ) ); ?></label></p>
			<p><button type="submit" class="button button-primary"><?php echo esc_html( $sntw_salts ? __( 'Write new salts', 'sentinel-watch' ) : __( 'Clean .htaccess', 'sentinel-watch' ) ); ?></button></p>
		</form>
	</section>
<?php endif; ?>
