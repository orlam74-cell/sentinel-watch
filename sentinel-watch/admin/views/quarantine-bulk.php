<?php
/**
 * Confirmation screen before several files are moved to quarantine.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\Components;
use NalO\SentinelWatch\Admin\Ui;

defined( 'ABSPATH' ) || exit;

Ui::out( Ui::header( __( 'Move files to quarantine', 'sentinel-watch' ), __( 'Check what will happen before you confirm. Nothing changes until you press the button.', 'sentinel-watch' ) ) );
?>
<p><a href="<?php echo esc_url( Admin::url( Admin::PAGE_FINDINGS ) ); ?>"><?php esc_html_e( '← Back to the findings', 'sentinel-watch' ); ?></a></p>
<?php
if ( $sntw['expired'] || ! $sntw['availability']['ok'] ) :
	?>
	<section class="sntw-card">
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php echo esc_html( $sntw['expired'] ? __( 'This selection has expired. Select the findings again.', 'sentinel-watch' ) : $sntw['availability']['message'] ); ?></span></p>
	</section>
	<?php
	return;
endif;

$sntw_repairs  = array_values( array_filter( $sntw['plan'], static fn( $i ) => ! empty( $i['repair'] ) ) );
$sntw_plan     = array_values( array_filter( $sntw['plan'], static fn( $i ) => empty( $i['repair'] ) ) );
$sntw_refused  = array_filter( $sntw_plan, static fn( $i ) => '' !== $i['refusal'] );
$sntw_single   = array_filter( $sntw_plan, static fn( $i ) => '' === $i['refusal'] && '' !== $i['single'] );
$sntw_verified = array_filter( $sntw_plan, static fn( $i ) => '' === $i['refusal'] && '' === $i['single'] && $i['verified'] );
$sntw_movable  = array_filter( $sntw_plan, static fn( $i ) => '' === $i['refusal'] && '' === $i['single'] && ! $i['verified'] && empty( $i['is_dir'] ) );
$sntw_outside  = array_filter( $sntw_movable, static fn( $i ) => ! $i['extension'] );
$sntw_folders  = array_filter( $sntw_plan, static fn( $i ) => '' === $i['refusal'] && ! empty( $i['is_dir'] ) );
$sntw_ext      = array_filter( $sntw_plan, static fn( $i ) => '' === $i['refusal'] && $i['extension'] );
$sntw_comp     = '' !== $sntw['component'] ? ( Components::all()[ $sntw['component'] ] ?? null ) : null;
?>

<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'Summary', 'sentinel-watch' ); ?></h2>
	<ul>
		<?php foreach ( $sntw_folders as $sntw_f ) : ?>
			<li>
				<strong>
				<?php
				echo esc_html(
					sprintf(
						/* translators: 1: plugin or theme folder name, 2: number of files. */
						'theme' === $sntw_f['type'] ? _n( 'The whole theme %1$s (%2$d file) is taken off the website and kept in quarantine.', 'The whole theme %1$s (%2$d files) is taken off the website and kept in quarantine.', (int) $sntw_f['files'], 'sentinel-watch' ) : _n( 'The whole plugin %1$s (%2$d file) is taken off the website and kept in quarantine.', 'The whole plugin %1$s (%2$d files) is taken off the website and kept in quarantine.', (int) $sntw_f['files'], 'sentinel-watch' ),
						basename( (string) $sntw_f['path'] ),
						(int) $sntw_f['files']
					)
				);
				?>
				</strong>
				<?php if ( ! empty( $sntw_f['active'] ) ) : ?>
					<?php esc_html_e( 'It is switched off first, without running its own code.', 'sentinel-watch' ); ?>
				<?php endif; ?>
			</li>
		<?php endforeach; ?>
		<?php if ( $sntw_movable || ( ! $sntw_folders && ! $sntw_repairs ) ) : ?>
		<li>
			<?php
			/* translators: %d: number of files. */
			echo esc_html( sprintf( _n( '%d file will be moved to quarantine.', '%d files will be moved to quarantine.', count( $sntw_movable ), 'sentinel-watch' ), count( $sntw_movable ) ) );
			?>
		</li>
		<?php endif; ?>
		<?php if ( $sntw_outside ) : ?>
			<li>
				<strong>
				<?php
				/* translators: %d: number of files. */
				echo esc_html( sprintf( _n( '%d of them is not part of a plugin or theme.', '%d of them are not part of a plugin or theme.', count( $sntw_outside ), 'sentinel-watch' ), count( $sntw_outside ) ) );
				?>
				</strong>
			</li>
		<?php endif; ?>
		<?php if ( $sntw_single ) : ?>
			<li>
				<?php
				/* translators: %d: number of files. */
				echo esc_html( sprintf( _n( '%d must-use plugin or file in the main WordPress folder is left in place: these often come from your host and are only quarantined one at a time.', '%d must-use plugins or files in the main WordPress folder are left in place: these often come from your host and are only quarantined one at a time.', count( $sntw_single ), 'sentinel-watch' ), count( $sntw_single ) ) );
				?>
			</li>
		<?php endif; ?>
		<?php if ( $sntw_folders ) : ?>
			<li><?php esc_html_e( 'Nothing is deleted: you can put everything back with one click under Sentinel Watch > Quarantine, or delete it there for good.', 'sentinel-watch' ); ?></li>
		<?php endif; ?>
		<?php if ( $sntw_verified ) : ?>
			<li>
				<?php
				/* translators: %d: number of files. */
				echo esc_html( sprintf( _n( '%d file matches the official WordPress.org checksum and is skipped, unless you tick the box below.', '%d files match the official WordPress.org checksums and are skipped, unless you tick the box below.', count( $sntw_verified ), 'sentinel-watch' ), count( $sntw_verified ) ) );
				?>
			</li>
		<?php endif; ?>
		<?php foreach ( $sntw_repairs as $sntw_r ) : ?>
			<li>
				<?php
				echo esc_html(
					\NalO\SentinelWatch\Core\Repair::KIND_HTACCESS === $sntw_r['repair']
						/* translators: %s: file path. */
						? sprintf( __( '%s is cleaned instead of quarantined: the suspicious lines are removed, the other rules stay, and a backup is made first.', 'sentinel-watch' ), $sntw_r['path'] )
						/* translators: %s: file path. */
						: sprintf( __( '%s stays: the website needs it. New salts are made separately under Repair, because they log everyone out.', 'sentinel-watch' ), $sntw_r['path'] )
				);
				?>
			</li>
		<?php endforeach; ?>
		<?php if ( $sntw_refused ) : ?>
			<li>
				<?php
				/* translators: %d: number of files. */
				echo esc_html( sprintf( _n( '%d file cannot be quarantined and is skipped (see the list).', '%d files cannot be quarantined and are skipped (see the list).', count( $sntw_refused ), 'sentinel-watch' ), count( $sntw_refused ) ) );
				?>
			</li>
		<?php endif; ?>
	</ul>
	<?php if ( $sntw_verified ) : ?>
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php esc_html_e( 'Files that match the official checksums are exactly the files published on WordPress.org. Findings in them are almost always normal code of that plugin (for example a bundled library). Quarantining them usually breaks the plugin without removing malware.', 'sentinel-watch' ); ?></span></p>
	<?php endif; ?>
	<?php if ( $sntw_ext && count( $sntw_ext ) > count( $sntw_folders ) ) : ?>
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php esc_html_e( 'Some files belong to a plugin or theme. That plugin or theme may stop working, or break pages, until you restore the files or reinstall it from a trusted source. To remove a whole plugin you trust, deleting and reinstalling it is usually better.', 'sentinel-watch' ); ?></span></p>
	<?php endif; ?>
</section>

<?php if ( $sntw_repairs ) : ?>
<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'Cleaned instead of quarantined', 'sentinel-watch' ); ?></h2>
	<p class="sntw-muted"><?php esc_html_e( 'The website does not work without these files, so they are not taken away. Their findings are real: the suspicious lines are removed instead.', 'sentinel-watch' ); ?></p>
	<ul class="sntw-action-list">
		<?php foreach ( $sntw_repairs as $sntw_r ) : ?>
			<?php
			$sntw_r_install = dirname( (string) $sntw_r['path'] );
			$sntw_r_install = '.' === $sntw_r_install ? '' : $sntw_r_install;
			?>
			<li>
				<div>
					<code><?php echo esc_html( $sntw_r['path'] ); ?></code>
					<span class="sntw-row-meta"><?php echo esc_html( \NalO\SentinelWatch\Core\Repair::KIND_HTACCESS === $sntw_r['repair'] ? __( 'Cleaned when you confirm below. Check the changes first if you like.', 'sentinel-watch' ) : __( 'Not changed here. Use "New salts" if an attacker may have had access.', 'sentinel-watch' ) ); ?></span>
				</div>
				<a class="button" href="
				<?php
				echo esc_url(
					Admin::url(
						Admin::PAGE_REPAIR,
						array(
							'repair'  => $sntw_r['repair'],
							'install' => $sntw_r_install,
						)
					)
				);
				?>
										"><?php echo esc_html( \NalO\SentinelWatch\Core\Repair::KIND_HTACCESS === $sntw_r['repair'] ? __( 'Show the changes', 'sentinel-watch' ) : __( 'New salts…', 'sentinel-watch' ) ); ?></a>
			</li>
		<?php endforeach; ?>
	</ul>
</section>
<?php endif; ?>

<?php if ( $sntw_plan ) : ?>
<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'Files', 'sentinel-watch' ); ?></h2>
	<div class="sntw-table-wrap">
		<table class="sntw-table">
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'File', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Size', 'sentinel-watch' ); ?></th>
					<th scope="col"><?php esc_html_e( 'What happens', 'sentinel-watch' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( array_slice( $sntw_plan, 0, 500 ) as $sntw_item ) : ?>
					<tr>
						<td class="sntw-path"><code><?php echo esc_html( $sntw_item['path'] ); ?></code><?php echo $sntw_item['finding'] ? '' : ' <span class="sntw-row-meta">' . esc_html__( 'no finding', 'sentinel-watch' ) . '</span>'; ?></td>
						<td><?php echo esc_html( ! empty( $sntw_item['is_dir'] ) && '' !== $sntw_item['refusal'] ? __( 'folder', 'sentinel-watch' ) : size_format( (int) $sntw_item['size'], 1 ) ); ?></td>
						<td>
							<?php
							if ( '' !== $sntw_item['refusal'] ) {
								echo esc_html( __( 'Skipped:', 'sentinel-watch' ) . ' ' . $sntw_item['refusal'] );
								// Offer the matching repair for this installation right here.
								$sntw_folder = dirname( (string) $sntw_item['path'] );
								$sntw_folder = '.' === $sntw_folder ? '' : $sntw_folder;
								$sntw_rkind  = '';
								if ( in_array( $sntw_folder, \NalO\SentinelWatch\Core\Repair::installs(), true ) ) {
									if ( '.htaccess' === basename( (string) $sntw_item['path'] ) ) {
										$sntw_rkind = \NalO\SentinelWatch\Core\Repair::KIND_HTACCESS;
									} elseif ( 'wp-config.php' === basename( (string) $sntw_item['path'] ) ) {
										$sntw_rkind = \NalO\SentinelWatch\Core\Repair::KIND_SALTS;
									}
								}
								if ( ! empty( $sntw_item['is_dir'] ) ) {
									echo ' <a class="button button-small" href="' . esc_url( \NalO\SentinelWatch\Admin\Admin::url( \NalO\SentinelWatch\Admin\Admin::PAGE_COMPS ) ) . '">' . esc_html__( 'Open Plugins and themes', 'sentinel-watch' ) . '</a>';
								}
								if ( '' !== $sntw_rkind ) {
									echo ' <a class="button button-small" href="' . esc_url(
										\NalO\SentinelWatch\Admin\Admin::url(
											\NalO\SentinelWatch\Admin\Admin::PAGE_REPAIR,
											array(
												'repair'  => $sntw_rkind,
												'install' => $sntw_folder,
											)
										)
									) . '">' . esc_html( \NalO\SentinelWatch\Core\Repair::KIND_HTACCESS === $sntw_rkind ? __( 'Clean this .htaccess…', 'sentinel-watch' ) : __( 'New salts…', 'sentinel-watch' ) ) . '</a>';
								}
							} elseif ( '' !== $sntw_item['single'] ) {
								echo esc_html__( 'Not part of this bulk action: these often come from your host. If you are sure, move it on its own:', 'sentinel-watch' ) . ' ';
								$sntw_host_ids = \NalO\SentinelWatch\Core\Host_Files::recognise( $sntw_item['path'] ) ? \NalO\SentinelWatch\Storage\Findings_Repo::ids_under( $sntw_item['path'], false ) : array();
								if ( $sntw_host_ids ) {
									// A known hosting file: the confirmation screen says what stops working without it.
									echo '<a class="button button-small" href="' . esc_url( \NalO\SentinelWatch\Admin\Admin::url( \NalO\SentinelWatch\Admin\Admin::PAGE_QUAR, array( 'confirm' => $sntw_host_ids[0] ) ) ) . '">' . esc_html__( 'Check and quarantine…', 'sentinel-watch' ) . '</a>';
								} else {
									\NalO\SentinelWatch\Admin\Quick_Actions::render_form( array( 'f:' . $sntw_item['path'] ), __( 'Move this one to quarantine', 'sentinel-watch' ), __( 'Yes, move to quarantine', 'sentinel-watch' ), false );
								}
							} elseif ( ! empty( $sntw_item['is_dir'] ) ) {
								echo esc_html(
									sprintf(
										/* translators: %d: number of files. */
										_n( 'Whole folder to quarantine (%d file)', 'Whole folder to quarantine (%d files)', (int) $sntw_item['files'], 'sentinel-watch' ),
										(int) $sntw_item['files']
									)
								);
							} elseif ( $sntw_item['verified'] ) {
								esc_html_e( 'Skipped unless ticked: matches the official checksum', 'sentinel-watch' );
							} else {
								esc_html_e( 'Moved to quarantine', 'sentinel-watch' );
							}
							?>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
	</div>
	<?php if ( count( $sntw_plan ) > 500 ) : ?>
		<p class="sntw-row-meta">
			<?php
			/* translators: %d: number of files not shown. */
			echo esc_html( sprintf( __( 'And %d more files.', 'sentinel-watch' ), count( $sntw_plan ) - 500 ) );
			?>
		</p>
	<?php endif; ?>
</section>
<?php endif; ?>

<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'Confirm', 'sentinel-watch' ); ?></h2>
	<?php if ( $sntw_comp && ! $sntw['folder'] ) : ?>
		<p>
			<a class="button" href="
			<?php
			echo esc_url(
				Admin::url(
					Admin::PAGE_QUAR,
					array(
						'bulk'   => $sntw['token'],
						'folder' => 1,
					)
				)
			);
			?>
									">
				<?php
				/* translators: %s: plugin or theme. */
				echo esc_html( sprintf( __( 'Also include the files without findings of %s…', 'sentinel-watch' ), Components::label( $sntw_comp ) ) );
				?>
			</a>
		</p>
	<?php endif; ?>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="sntw_quarantine_bulk">
		<input type="hidden" name="bulk" value="<?php echo esc_attr( $sntw['token'] ); ?>">
		<?php if ( $sntw['folder'] ) : ?>
			<input type="hidden" name="include_folder" value="1">
		<?php endif; ?>
		<?php wp_nonce_field( 'sntw_quarantine_bulk' ); ?>
		<p>
			<label for="sntw-qb-reason"><?php esc_html_e( 'Reason (optional, stored in the review log)', 'sentinel-watch' ); ?></label>
			<textarea id="sntw-qb-reason" name="reason" rows="2" class="large-text" maxlength="1000"></textarea>
		</p>
		<?php if ( $sntw_verified ) : ?>
			<p><label><input type="checkbox" name="include_verified" value="1"> <?php esc_html_e( 'Also quarantine the files that match the official checksums (not recommended).', 'sentinel-watch' ); ?></label></p>
		<?php endif; ?>
		<?php
		$sntw_ht_only = ! $sntw_folders && ! $sntw_movable && array_filter( $sntw_repairs, static fn( $i ) => \NalO\SentinelWatch\Core\Repair::KIND_HTACCESS === $i['repair'] );
		if ( $sntw_ht_only ) {
			$sntw_check  = __( 'Yes, remove the suspicious lines (a backup is made first).', 'sentinel-watch' );
			$sntw_submit = __( 'Clean up', 'sentinel-watch' );
		} elseif ( $sntw_folders ) {
			$sntw_check  = __( 'Yes, take this off the website and keep it in quarantine.', 'sentinel-watch' );
			$sntw_submit = __( 'Move to quarantine', 'sentinel-watch' );
		} else {
			$sntw_check  = __( 'I understand that these files are removed from the website and kept in quarantine.', 'sentinel-watch' );
			$sntw_submit = __( 'Move files to quarantine', 'sentinel-watch' );
		}
		?>
		<p><label><input type="checkbox" name="confirm" value="1" required> <?php echo esc_html( $sntw_check ); ?></label></p>
		<p><button type="submit" class="button button-primary"><?php echo esc_html( $sntw_submit ); ?></button></p>
	</form>
</section>
