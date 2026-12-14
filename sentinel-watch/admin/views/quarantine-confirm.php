<?php
/**
 * Confirmation screen before a file is moved to quarantine.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Detection\Rules;

defined( 'ABSPATH' ) || exit;

$sntw_row  = $sntw['row'];
$sntw_back = $sntw_row ? Admin::url( Admin::PAGE_FINDINGS, array( 'finding' => (int) $sntw_row->id ) ) : Admin::url( Admin::PAGE_FINDINGS );

Ui::out( Ui::header( __( 'Move to quarantine', 'sentinel-watch' ), __( 'Check what will happen before you confirm. Nothing changes until you press the button.', 'sentinel-watch' ) ) );
?>
<p><a href="<?php echo esc_url( $sntw_back ); ?>"><?php esc_html_e( '← Back to the finding', 'sentinel-watch' ); ?></a></p>

<?php if ( ! $sntw_row || '' !== $sntw['refusal'] || ! $sntw['availability']['ok'] ) : ?>
	<section class="sntw-card">
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php echo esc_html( '' !== $sntw['refusal'] ? $sntw['refusal'] : $sntw['availability']['message'] ); ?></span></p>
	</section>
	<?php
	return;
endif;
?>

<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'File', 'sentinel-watch' ); ?></h2>
	<dl class="sntw-facts">
		<dt><?php esc_html_e( 'Path', 'sentinel-watch' ); ?></dt>
		<dd><code><?php echo esc_html( (string) $sntw_row->path ); ?></code></dd>
		<dt><?php esc_html_e( 'Size', 'sentinel-watch' ); ?></dt>
		<dd><?php echo esc_html( size_format( (int) $sntw['size'], 1 ) ); ?></dd>
		<dt><?php esc_html_e( 'File SHA-256', 'sentinel-watch' ); ?></dt>
		<dd><code class="sntw-hash"><?php echo esc_html( (string) $sntw['sha256'] ); ?></code></dd>
	</dl>

	<h3><?php esc_html_e( 'Findings in this file', 'sentinel-watch' ); ?></h3>
	<ul class="sntw-log">
		<?php foreach ( $sntw['findings'] as $sntw_f ) : ?>
			<?php $sntw_rule = Rules::get( (string) $sntw_f->rule_id ); ?>
			<li><?php Ui::out( Ui::severity_badge( (string) $sntw_f->severity ) ); ?> <?php echo esc_html( $sntw_rule['title'] ); ?></li>
		<?php endforeach; ?>
	</ul>
</section>

<section class="sntw-card">
	<h2 class="sntw-card-title"><?php esc_html_e( 'What happens', 'sentinel-watch' ); ?></h2>
	<ol>
		<li><?php esc_html_e( 'A compressed copy is stored in the protected quarantine folder and checked against the SHA-256 above.', 'sentinel-watch' ); ?></li>
		<li><?php esc_html_e( 'Only when the copy is correct, the file is removed from its place.', 'sentinel-watch' ); ?></li>
		<li><?php esc_html_e( 'The findings of this file are closed. You can restore the file at any time under Sentinel Watch > Quarantine.', 'sentinel-watch' ); ?></li>
	</ol>
	<?php if ( ! empty( $sntw['host'] ) ) : ?>
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><strong>
		<?php
		/* translators: %s: hosting provider. */
		echo esc_html( sprintf( __( 'This is a known file of your hosting package (%s).', 'sentinel-watch' ), $sntw['host']['host'] ) );
		?>
		</strong> <?php echo esc_html( $sntw['host']['effect'] ); ?> <?php esc_html_e( 'Only quarantine it if your host confirms it is not theirs.', 'sentinel-watch' ); ?></span></p>
	<?php elseif ( '' !== $sntw['single'] ) : ?>
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php echo esc_html( 'mu' === \NalO\SentinelWatch\Core\Host_Files::place_of( (string) $sntw_row->path ) ? __( 'This is a must-use plugin: WordPress always loads it. Hosts often place such files (for updates, backups or security). Check that it is not from your host before you quarantine it.', 'sentinel-watch' ) : __( 'This file is in the main WordPress folder. Hosts and installers sometimes place files here. Check that it is not from your host before you quarantine it.', 'sentinel-watch' ) ); ?></span></p>
	<?php endif; ?>
	<?php if ( ! empty( $sntw['verified'] ) ) : ?>
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php esc_html_e( 'This file matches the official WordPress.org checksum: it is exactly the file that was published. A finding in it is almost always normal code of that plugin. Quarantining it usually breaks the plugin without removing malware.', 'sentinel-watch' ); ?></span></p>
	<?php endif; ?>
	<?php if ( $sntw['extension'] && empty( $sntw['host'] ) && '' === $sntw['single'] ) : ?>
		<p class="sntw-callout sntw-callout-warning"><?php Ui::out( Ui::icon( 'alert' ) ); ?> <span><?php esc_html_e( 'This file belongs to a plugin or theme. That plugin or theme may stop working, or break pages, until you restore the file or reinstall it from a trusted source.', 'sentinel-watch' ); ?></span></p>
	<?php endif; ?>

	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="sntw_quarantine">
		<input type="hidden" name="finding" value="<?php echo esc_attr( (string) $sntw_row->id ); ?>">
		<input type="hidden" name="sha256" value="<?php echo esc_attr( (string) $sntw['sha256'] ); ?>">
		<?php wp_nonce_field( 'sntw_quarantine' ); ?>
		<p>
			<label for="sntw-q-reason"><?php esc_html_e( 'Reason (optional, stored in the review log)', 'sentinel-watch' ); ?></label>
			<textarea id="sntw-q-reason" name="reason" rows="2" class="large-text" maxlength="1000"></textarea>
		</p>
		<p><label><input type="checkbox" name="confirm" value="1" required> <?php esc_html_e( 'I understand that this file is removed from the website and kept in quarantine.', 'sentinel-watch' ); ?></label></p>
		<p><button type="submit" class="button button-primary"><?php esc_html_e( 'Move to quarantine', 'sentinel-watch' ); ?></button></p>
	</form>
</section>
