<?php
/**
 * Finding detail view: the six questions, the exact code and the review actions.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\Review_Service;
use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Core\Quarantine;
use NalO\SentinelWatch\Core\Repair;
use NalO\SentinelWatch\Core\Redactor;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Detection\Rules;
use NalO\SentinelWatch\Scanners\Registry;
use NalO\SentinelWatch\Storage\Audit_Log;
use NalO\SentinelWatch\Storage\Findings_Repo;

defined( 'ABSPATH' ) || exit;

$sntw_row  = $sntw['row'];
$sntw_back = Admin::url( Admin::PAGE_FINDINGS );

if ( ! $sntw_row ) {
	Ui::out( Ui::header( __( 'Finding not found', 'sentinel-watch' ) ) );
	echo '<p><a href="' . esc_url( $sntw_back ) . '">' . esc_html__( '← Back to findings', 'sentinel-watch' ) . '</a></p>';
	return;
}

$sntw_rule    = Rules::get( (string) $sntw_row->rule_id );
$sntw_modules = Registry::labels();
$sntw_context = json_decode( (string) $sntw_row->context, true );
$sntw_context = is_array( $sntw_context ) ? $sntw_context : array();
$sntw_is_file = Review_Service::is_file_path( (string) $sntw_row->path ) && 'component.cluster' !== (string) $sntw_row->rule_id && 'vulns' !== (string) $sntw_row->module;
$sntw_dir     = $sntw_is_file ? dirname( (string) $sntw_row->path ) : '';
$sntw_dir     = '.' === $sntw_dir ? '' : $sntw_dir;
$sntw_kind    = (string) $sntw_row->kind;

Ui::out( Ui::header( $sntw_rule['title'], ( $sntw_modules[ $sntw_row->module ] ?? $sntw_row->module ) . ' · ' . Severity::kind_label( $sntw_kind ) ) );
?>
<p><a href="<?php echo esc_url( $sntw_back ); ?>"><?php esc_html_e( '← Back to findings', 'sentinel-watch' ); ?></a></p>

<div class="sntw-detail-grid">
	<div class="sntw-detail-main">
		<section class="sntw-card">
			<div class="sntw-detail-badges">
				<?php Ui::out( Ui::severity_badge( (string) $sntw_row->severity ) ); ?>
				<?php Ui::out( Ui::status_badge( $sntw_row ) ); ?>
				<span class="sntw-kind sntw-kind-<?php echo esc_attr( $sntw_kind ); ?>"><?php echo esc_html( Severity::kind_label( $sntw_kind ) ); ?></span>
			</div>

			<dl class="sntw-qa">
				<dt><?php esc_html_e( '1. What was found?', 'sentinel-watch' ); ?></dt>
				<dd>
					<p><?php echo esc_html( $sntw_rule['title'] ); ?>.
					<?php
					$sntw_users_rule = 'rest.users_exposed' === (string) $sntw_row->rule_id;
					if ( ! $sntw_users_rule && 'vulns' !== (string) $sntw_row->module && ! empty( $sntw_context['count'] ) && (int) $sntw_context['count'] > 1 ) {
						/* translators: %d: number of occurrences. */
						echo ' ' . esc_html( sprintf( __( 'Seen %d times in this file.', 'sentinel-watch' ), (int) $sntw_context['count'] ) );
					}
					?>
					</p>
					<?php if ( $sntw_users_rule ) : ?>
						<?php $sntw_names = array_filter( array_map( 'trim', explode( ',', (string) $sntw_row->evidence ) ) ); ?>
						<p>
							<?php
							/* translators: %s: address of the REST API route. */
							echo esc_html( sprintf( __( 'Anyone can open %s and see these usernames:', 'sentinel-watch' ), home_url( '/wp-json/wp/v2/users' ) ) );
							?>
						</p>
						<?php if ( $sntw_names ) : ?>
							<ul class="sntw-list">
								<?php foreach ( $sntw_names as $sntw_name ) : ?>
									<li><code><?php echo esc_html( $sntw_name ); ?></code></li>
								<?php endforeach; ?>
							</ul>
						<?php endif; ?>
						<?php if ( (int) ( $sntw_context['count'] ?? 0 ) > count( $sntw_names ) ) : ?>
							<p class="sntw-muted">
								<?php
								/* translators: %d: number of users. */
								echo esc_html( sprintf( __( '%d users in total; the first 10 are shown.', 'sentinel-watch' ), (int) $sntw_context['count'] ) );
								?>
							</p>
						<?php endif; ?>
						<p><a class="button button-primary" href="<?php echo esc_url( Admin::url( Admin::PAGE_REPAIR ) . '#sntw-hide-users' ); ?>"><?php esc_html_e( 'Hide usernames from visitors…', 'sentinel-watch' ); ?></a></p>
					<?php elseif ( 'vulns' === (string) $sntw_row->module && ! empty( $sntw_context['vulns'] ) ) : ?>
						<?php require __DIR__ . '/partials/vuln-table.php'; ?>
					<?php elseif ( 'vulns' === (string) $sntw_row->module && '' !== (string) $sntw_row->evidence ) : ?>
						<?php foreach ( array_filter( explode( "\n", (string) $sntw_row->evidence ) ) as $sntw_line ) : ?>
							<p><?php echo esc_html( $sntw_line ); ?></p>
						<?php endforeach; ?>
					<?php elseif ( '' !== (string) $sntw_row->evidence ) : ?>
						<p class="sntw-code-label"><?php esc_html_e( 'Exact code or text (shown as plain text, secrets hidden):', 'sentinel-watch' ); ?></p>
						<pre class="sntw-code" tabindex="0"><code><?php echo esc_html( Redactor::redact( (string) $sntw_row->evidence ) ); ?></code></pre>
					<?php endif; ?>
					<?php
					$sntw_notes = array_values( array_diff( (array) ( $sntw_context['notes'] ?? array() ), array( 'loopback' ) ) );
					if ( $sntw_notes ) :
						?>
						<p class="sntw-muted"><?php echo esc_html( __( 'Details:', 'sentinel-watch' ) . ' ' . implode( '; ', array_map( 'strval', $sntw_notes ) ) ); ?></p>
					<?php endif; ?>
				</dd>

				<dt><?php esc_html_e( '2. Where was it found?', 'sentinel-watch' ); ?></dt>
				<dd>
					<p><code class="sntw-path-code"><?php echo esc_html( (string) $sntw_row->path ); ?></code></p>
					<?php if ( $sntw_row->line ) : ?>
						<p>
							<?php
							$sntw_lines = array_slice( array_map( 'intval', (array) ( $sntw_context['lines'] ?? array( (int) $sntw_row->line ) ) ), 0, 20 );
							/* translators: %s: line numbers. */
							echo esc_html( sprintf( _n( 'Line %s', 'Lines %s', count( $sntw_lines ), 'sentinel-watch' ), implode( ', ', $sntw_lines ) ) );
							?>
						</p>
					<?php endif; ?>
				</dd>

				<dt><?php esc_html_e( '3. Why is this suspicious?', 'sentinel-watch' ); ?></dt>
				<dd><p><?php echo esc_html( $sntw_rule['why'] ); ?></p></dd>

				<dt><?php esc_html_e( '4. What is the possible risk?', 'sentinel-watch' ); ?></dt>
				<dd><p><?php echo esc_html( $sntw_rule['risk'] ); ?></p></dd>

				<dt><?php esc_html_e( '5. How can you check this?', 'sentinel-watch' ); ?></dt>
				<dd><p><?php echo esc_html( $sntw_rule['check'] ); ?></p></dd>

				<dt><?php esc_html_e( '6. What is the recommended action?', 'sentinel-watch' ); ?></dt>
				<dd><p><?php echo esc_html( $sntw_rule['fix'] ); ?></p></dd>
			</dl>

			<?php if ( 'rest' === $sntw_row->module ) : ?>
				<p class="sntw-callout sntw-callout-info"><?php Ui::out( Ui::icon( 'info' ) ); ?><span><?php esc_html_e( 'This check was done from your own server. A visitor from outside may see a different result, for example because of a firewall, CDN or a block on requests to the site itself.', 'sentinel-watch' ); ?></span></p>
			<?php endif; ?>
			<p class="sntw-muted">
				<?php
				if ( Severity::KIND_VULNERABILITY === $sntw_kind ) {
					esc_html_e( 'This is a confirmed weakness on your site: action is recommended.', 'sentinel-watch' );
				} elseif ( Severity::KIND_INFO === $sntw_kind ) {
					esc_html_e( 'This is for your information. No action is needed unless the details surprise you.', 'sentinel-watch' );
				} else {
					esc_html_e( 'This is an indicator, not proof. Check it, then mark it as trusted or fix the cause.', 'sentinel-watch' );
				}
				?>
			</p>
		</section>
	</div>

	<aside class="sntw-detail-side">
		<?php
		// One card with the action that fits this file; never a button that would refuse.
		$sntw_open_file = $sntw_is_file && null === $sntw_row->resolved_scan_id && Findings_Repo::STATUS_QUARANTINED !== (string) $sntw_row->status;
		$sntw_r_kind    = $sntw_open_file ? Admin::repair_kind_for( (string) $sntw_row->path ) : '';
		$sntw_r_install = dirname( (string) $sntw_row->path );
		$sntw_r_install = '.' === $sntw_r_install ? '' : $sntw_r_install;
		if ( '../wp-config.php' === (string) $sntw_row->path && $sntw_open_file ) {
			$sntw_r_kind    = Repair::KIND_SALTS;
			$sntw_r_install = '';
		}
		$sntw_r_url     = Admin::url(
			Admin::PAGE_REPAIR,
			array(
				'repair'  => '' === $sntw_r_kind ? Repair::KIND_HTACCESS : $sntw_r_kind,
				'install' => $sntw_r_install,
			)
		);
		$sntw_q_refusal = $sntw_open_file && '' === $sntw_r_kind ? Quarantine::refusal( (string) $sntw_row->path ) : '';
		if ( $sntw_open_file && ! is_dir( \NalO\SentinelWatch\Core\Paths::absolute( (string) $sntw_row->path ) ) ) :
			?>
			<section class="sntw-card sntw-card-action" id="sntw-action">
				<h2 class="sntw-card-title"><?php esc_html_e( 'What you can do', 'sentinel-watch' ); ?></h2>
				<?php if ( Repair::KIND_HTACCESS === $sntw_r_kind ) : ?>
					<p><?php esc_html_e( 'The website needs this .htaccess, so it is not moved to quarantine. Clean it instead: the suspicious lines are removed, the standard WordPress rules and complete plugin blocks without a finding stay, and a backup is made first.', 'sentinel-watch' ); ?></p>
					<?php \NalO\SentinelWatch\Admin\Quick_Actions::render_form( array( 'h:' . $sntw_r_install ), __( 'Clean up this .htaccess', 'sentinel-watch' ), __( 'Yes, clean up', 'sentinel-watch' ), true ); ?>
					<p><a href="<?php echo esc_url( $sntw_r_url ); ?>"><?php esc_html_e( 'Show the changes first', 'sentinel-watch' ); ?></a></p>
				<?php elseif ( Repair::KIND_SALTS === $sntw_r_kind ) : ?>
					<p><?php esc_html_e( 'The website needs wp-config.php, so it is not moved to quarantine. Change the setting as described under 6. After a break-in, also make new salts: that makes every stolen login cookie worthless. A checked backup is made first.', 'sentinel-watch' ); ?></p>
					<p><a class="button button-primary" href="<?php echo esc_url( $sntw_r_url ); ?>"><?php esc_html_e( 'New salts…', 'sentinel-watch' ); ?></a></p>
				<?php elseif ( '' === $sntw_q_refusal ) : ?>
					<?php $sntw_single = \NalO\SentinelWatch\Core\Host_Files::single_only( (string) $sntw_row->path ); ?>
					<p><?php esc_html_e( 'Move this file to quarantine: the website no longer uses it, a checked copy is kept, and you can put it back with one click.', 'sentinel-watch' ); ?></p>
					<?php if ( '' !== $sntw_single ) : ?>
						<p class="sntw-muted"><?php echo esc_html( \NalO\SentinelWatch\Core\Host_Files::single_note( (string) $sntw_row->path ) ); ?></p>
					<?php endif; ?>
					<?php if ( \NalO\SentinelWatch\Core\Host_Files::recognise( (string) $sntw_row->path ) ) : ?>
						<?php // A known hosting file: the confirmation screen says what stops working without it. ?>
						<p><a class="button button-primary" href="<?php echo esc_url( Admin::url( Admin::PAGE_QUAR, array( 'confirm' => (int) $sntw_row->id ) ) ); ?>"><?php esc_html_e( 'Check and quarantine…', 'sentinel-watch' ); ?></a></p>
					<?php else : ?>
						<?php \NalO\SentinelWatch\Admin\Quick_Actions::render_form( array( 'n:' . (int) $sntw_row->id ), __( 'Move file to quarantine', 'sentinel-watch' ), __( 'Yes, move to quarantine', 'sentinel-watch' ), true ); ?>
					<?php endif; ?>
				<?php else : ?>
					<p><?php echo esc_html( $sntw_q_refusal ); ?></p>
					<p class="sntw-muted"><?php esc_html_e( 'Checked it and it is fine? Mark it as trusted below.', 'sentinel-watch' ); ?></p>
				<?php endif; ?>
			</section>
		<?php endif; ?>
		<?php if ( 'vulns' === (string) $sntw_row->module && null === $sntw_row->resolved_scan_id ) : ?>
			<?php require __DIR__ . '/partials/vuln-action.php'; ?>
		<?php endif; ?>
		<section class="sntw-card">
			<h2 class="sntw-card-title"><?php esc_html_e( 'Review', 'sentinel-watch' ); ?></h2>
			<?php if ( Findings_Repo::STATUS_OPEN !== $sntw_row->status && '' !== (string) $sntw_row->status_reason ) : ?>
				<p class="sntw-muted">
					<?php
					/* translators: %s: reason. */
					echo esc_html( sprintf( __( 'Reason: %s', 'sentinel-watch' ), Redactor::redact( (string) $sntw_row->status_reason ) ) );
					?>
				</p>
			<?php endif; ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="sntw-review-form">
				<input type="hidden" name="action" value="sntw_review">
				<input type="hidden" name="ids[]" value="<?php echo esc_attr( (string) $sntw_row->id ); ?>">
				<?php wp_nonce_field( 'sntw_review' ); ?>
				<fieldset>
					<legend><?php esc_html_e( 'Applies to', 'sentinel-watch' ); ?></legend>
					<label><input type="radio" name="scope" value="finding" checked> <?php esc_html_e( 'This finding', 'sentinel-watch' ); ?></label>
					<?php if ( $sntw_is_file ) : ?>
						<label><input type="radio" name="scope" value="file"> <?php esc_html_e( 'All findings in this file', 'sentinel-watch' ); ?></label>
						<?php if ( '' !== $sntw_dir ) : ?>
							<label><input type="radio" name="scope" value="dir"> <?php esc_html_e( 'All findings in this folder:', 'sentinel-watch' ); ?> <code><?php echo esc_html( $sntw_dir ); ?></code></label>
							<input type="hidden" name="dir" value="<?php echo esc_attr( $sntw_dir ); ?>">
						<?php endif; ?>
					<?php endif; ?>
				</fieldset>
				<p>
					<label for="sntw-reason"><?php esc_html_e( 'Reason (optional, stored in the review log)', 'sentinel-watch' ); ?></label>
					<textarea id="sntw-reason" name="reason" rows="2" class="widefat" maxlength="1000"></textarea>
				</p>
				<div class="sntw-review-buttons">
					<button type="submit" name="review_action" value="trust" class="button button-primary"><?php Ui::out( Ui::icon( 'ok' ) ); ?> <span><?php esc_html_e( 'Trusted', 'sentinel-watch' ); ?></span></button>
					<button type="submit" name="review_action" value="ignore" class="button"><?php esc_html_e( 'Ignored', 'sentinel-watch' ); ?></button>
					<button type="submit" name="review_action" value="reassess" class="button"><?php esc_html_e( 'Review again', 'sentinel-watch' ); ?></button>
				</div>
				<?php if ( $sntw_is_file ) : ?>
					<p class="sntw-muted"><?php esc_html_e( 'Trust applies to this exact file version. If the file changes later, it is reported again.', 'sentinel-watch' ); ?></p>
				<?php endif; ?>
			</form>
		</section>

		<?php if ( null === $sntw_row->resolved_scan_id && Quarantine::component_folder( (string) $sntw_row->path ) && is_dir( \NalO\SentinelWatch\Core\Paths::absolute( (string) $sntw_row->path ) ) ) : ?>
			<?php $sntw_comp_info = Quarantine::component_folder( (string) $sntw_row->path ); ?>
			<section class="sntw-card">
				<h2 class="sntw-card-title"><?php echo esc_html( 'theme' === $sntw_comp_info['type'] ? __( 'Take this theme off the website', 'sentinel-watch' ) : __( 'Take this plugin off the website', 'sentinel-watch' ) ); ?></h2>
				<p><?php esc_html_e( 'Moves the whole folder to quarantine in one step. The website no longer uses it, and you can put it back with one click.', 'sentinel-watch' ); ?></p>
				<?php \NalO\SentinelWatch\Admin\Quick_Actions::render_form( array( 'd:' . (string) $sntw_row->path ), 'theme' === $sntw_comp_info['type'] ? __( 'Move the whole theme to quarantine', 'sentinel-watch' ) : __( 'Move the whole plugin to quarantine', 'sentinel-watch' ), __( 'Yes, move to quarantine', 'sentinel-watch' ), true ); ?>
			</section>
		<?php endif; ?>

		<?php if ( 'component.cluster' === (string) $sntw_row->rule_id ) : ?>
			<section class="sntw-card">
				<h2 class="sntw-card-title"><?php esc_html_e( 'Plugins and themes', 'sentinel-watch' ); ?></h2>
				<p><?php esc_html_e( 'See the verdict of this component, which files differ from the official version and the advice for a clean reinstall.', 'sentinel-watch' ); ?></p>
				<p><a class="button" href="<?php echo esc_url( Admin::url( Admin::PAGE_COMPS, array( 'verdict' => 'cluster' ) ) ); ?>"><?php esc_html_e( 'Open Plugins and themes', 'sentinel-watch' ); ?></a></p>
			</section>
		<?php endif; ?>

		<section class="sntw-card">
			<h2 class="sntw-card-title"><?php esc_html_e( 'Facts', 'sentinel-watch' ); ?></h2>
			<dl class="sntw-facts">
				<dt><?php esc_html_e( 'First seen', 'sentinel-watch' ); ?></dt>
				<dd><?php echo esc_html( Ui::date( (string) $sntw_row->created_at ) ); ?></dd>
				<dt><?php esc_html_e( 'Last confirmed', 'sentinel-watch' ); ?></dt>
				<dd><?php echo esc_html( Ui::date( (string) $sntw_row->updated_at ) ); ?></dd>
				<dt><?php esc_html_e( 'Rule', 'sentinel-watch' ); ?></dt>
				<dd><code><?php echo esc_html( (string) $sntw_row->rule_id ); ?></code></dd>
				<?php if ( '' !== (string) $sntw_row->file_sha256 ) : ?>
					<dt><?php esc_html_e( 'File SHA-256', 'sentinel-watch' ); ?></dt>
					<dd><code class="sntw-hash"><?php echo esc_html( (string) $sntw_row->file_sha256 ); ?></code></dd>
				<?php endif; ?>
				<?php if ( null !== $sntw_row->resolved_scan_id ) : ?>
					<dt><?php esc_html_e( 'Resolved', 'sentinel-watch' ); ?></dt>
					<dd><?php esc_html_e( 'No longer detected in a later scan.', 'sentinel-watch' ); ?></dd>
				<?php endif; ?>
			</dl>
		</section>

		<section class="sntw-card">
			<h2 class="sntw-card-title"><?php esc_html_e( 'Review log', 'sentinel-watch' ); ?></h2>
			<?php
			$sntw_log = Audit_Log::for_object( 'finding', (string) $sntw_row->id );
			if ( ! $sntw_log ) :
				?>
				<p class="sntw-muted"><?php esc_html_e( 'No decisions yet.', 'sentinel-watch' ); ?></p>
			<?php else : ?>
				<ul class="sntw-log">
					<?php
					$sntw_actions = array(
						'finding_trusted' => __( 'Marked as trusted', 'sentinel-watch' ),
						'finding_ignored' => __( 'Marked as ignored', 'sentinel-watch' ),
						'finding_open'    => __( 'Set to review again', 'sentinel-watch' ),
					);
					foreach ( $sntw_log as $sntw_entry ) :
						$sntw_user = get_userdata( (int) $sntw_entry->user_id );
						?>
						<li>
							<strong><?php echo esc_html( $sntw_actions[ $sntw_entry->action ] ?? $sntw_entry->action ); ?></strong>
							<span class="sntw-muted"><?php echo esc_html( Ui::date( (string) $sntw_entry->created_at ) . ' · ' . ( $sntw_user ? $sntw_user->display_name : __( 'unknown user', 'sentinel-watch' ) ) ); ?></span>
							<?php if ( '' !== (string) $sntw_entry->reason ) : ?>
								<span><?php echo esc_html( Redactor::redact( (string) $sntw_entry->reason ) ); ?></span>
							<?php endif; ?>
						</li>
					<?php endforeach; ?>
				</ul>
			<?php endif; ?>
		</section>
	</aside>
</div>
