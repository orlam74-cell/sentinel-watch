<?php
/**
 * Findings list view.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\Components;
use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Detection\Rules;
use NalO\SentinelWatch\Scanners\Registry;
use NalO\SentinelWatch\Storage\Findings_Repo;

defined( 'ABSPATH' ) || exit;

$sntw_filters  = $sntw['filters'];
$sntw_f        = static function ( string $key ) use ( $sntw_filters ): string {
	return isset( $sntw_filters[ $key ] ) ? (string) $sntw_filters[ $key ] : '';
};
$sntw_status   = '' === $sntw_f( 'status' ) ? 'active' : $sntw_f( 'status' );
$sntw_modules  = Registry::labels();
$sntw_installs = Paths::nested_installs();
sort( $sntw_installs );
$sntw_args       = Admin::filter_args( $sntw_filters );
$sntw_components = Components::all();
$sntw_publishers = Components::publishers();

$sntw_export_url = wp_nonce_url( add_query_arg( array_merge( array( 'action' => 'sntw_export' ), $sntw_args ), admin_url( 'admin-post.php' ) ), 'sntw_export' );

Ui::out( Ui::header( __( 'Findings', 'sentinel-watch' ), __( 'Everything the scanner reported. Open a finding to see the exact code, where it is and what to do.', 'sentinel-watch' ) ) );

$sntw_view_counts = Findings_Repo::status_view_counts();
$sntw_view_labels = array(
	'active'      => __( 'Needs review', 'sentinel-watch' ),
	'quarantined' => __( 'In quarantine', 'sentinel-watch' ),
	'trusted'     => __( 'Trusted', 'sentinel-watch' ),
	'ignored'     => __( 'Ignored', 'sentinel-watch' ),
	'resolved'    => __( 'Resolved', 'sentinel-watch' ),
);
?>

<nav class="sntw-status-views" aria-label="<?php esc_attr_e( 'Findings by status', 'sentinel-watch' ); ?>">
	<ul>
		<?php foreach ( $sntw_view_labels as $sntw_view => $sntw_view_label ) : ?>
			<li>
				<a href="
				<?php
				echo esc_url(
					add_query_arg(
						array(
							'page'   => Admin::PAGE_FINDINGS,
							'status' => $sntw_view,
						),
						admin_url( 'admin.php' )
					)
				);
				?>
							"<?php echo $sntw_status === $sntw_view ? ' aria-current="page" class="current"' : ''; ?>><?php echo esc_html( $sntw_view_label ); ?> <span class="count">(<?php echo esc_html( number_format_i18n( $sntw_view_counts[ $sntw_view ] ) ); ?>)</span></a>
			</li>
		<?php endforeach; ?>
	</ul>
</nav>
<?php if ( 'quarantined' === $sntw_status ) : ?>
	<p class="sntw-muted"><?php esc_html_e( 'These findings belong to files that you moved to quarantine. They are not counted in the score. Restore or delete the files on the Quarantine page.', 'sentinel-watch' ); ?> <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . Admin::PAGE_QUAR ) ); ?>"><?php esc_html_e( 'Open Quarantine', 'sentinel-watch' ); ?></a></p>
<?php endif; ?>

<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" class="sntw-card sntw-filters" role="search" aria-label="<?php esc_attr_e( 'Filter findings', 'sentinel-watch' ); ?>">
	<input type="hidden" name="page" value="<?php echo esc_attr( Admin::PAGE_FINDINGS ); ?>">
	<div class="sntw-filter">
		<label for="sntw-f-severity"><?php esc_html_e( 'Risk', 'sentinel-watch' ); ?></label>
		<select id="sntw-f-severity" name="severity">
			<option value=""><?php esc_html_e( 'All risks', 'sentinel-watch' ); ?></option>
			<?php foreach ( Severity::all() as $sntw_sev ) : ?>
				<option value="<?php echo esc_attr( $sntw_sev ); ?>" <?php selected( $sntw_f( 'severity' ), $sntw_sev ); ?>><?php echo esc_html( Severity::label( $sntw_sev ) ); ?></option>
			<?php endforeach; ?>
		</select>
	</div>
	<div class="sntw-filter">
		<label for="sntw-f-status"><?php esc_html_e( 'Status', 'sentinel-watch' ); ?></label>
		<select id="sntw-f-status" name="status">
			<option value="active" <?php selected( $sntw_status, 'active' ); ?>><?php esc_html_e( 'Needs review', 'sentinel-watch' ); ?></option>
			<option value="trusted" <?php selected( $sntw_status, 'trusted' ); ?>><?php esc_html_e( 'Trusted', 'sentinel-watch' ); ?></option>
			<option value="ignored" <?php selected( $sntw_status, 'ignored' ); ?>><?php esc_html_e( 'Ignored', 'sentinel-watch' ); ?></option>
			<option value="quarantined" <?php selected( $sntw_status, 'quarantined' ); ?>><?php esc_html_e( 'In quarantine', 'sentinel-watch' ); ?></option>
			<option value="resolved" <?php selected( $sntw_status, 'resolved' ); ?>><?php esc_html_e( 'Resolved', 'sentinel-watch' ); ?></option>
			<option value="all" <?php selected( $sntw_status, 'all' ); ?>><?php esc_html_e( 'All statuses', 'sentinel-watch' ); ?></option>
		</select>
	</div>
	<div class="sntw-filter">
		<label for="sntw-f-module"><?php esc_html_e( 'Module', 'sentinel-watch' ); ?></label>
		<select id="sntw-f-module" name="module">
			<option value=""><?php esc_html_e( 'All modules', 'sentinel-watch' ); ?></option>
			<?php foreach ( $sntw_modules as $sntw_id => $sntw_label ) : ?>
				<option value="<?php echo esc_attr( $sntw_id ); ?>" <?php selected( $sntw_f( 'module' ), $sntw_id ); ?>><?php echo esc_html( $sntw_label ); ?></option>
			<?php endforeach; ?>
		</select>
	</div>
	<?php if ( $sntw_installs ) : ?>
	<div class="sntw-filter">
		<label for="sntw-f-install"><?php esc_html_e( 'Installation', 'sentinel-watch' ); ?></label>
		<select id="sntw-f-install" name="install">
			<option value=""><?php esc_html_e( 'All installations', 'sentinel-watch' ); ?></option>
			<option value="main" <?php selected( $sntw_f( 'install' ), 'main' ); ?>><?php esc_html_e( 'Main installation', 'sentinel-watch' ); ?></option>
			<?php foreach ( $sntw_installs as $sntw_dir ) : ?>
				<option value="<?php echo esc_attr( $sntw_dir ); ?>" <?php selected( $sntw_f( 'install' ), $sntw_dir ); ?>><?php echo esc_html( $sntw_dir . '/' ); ?></option>
			<?php endforeach; ?>
		</select>
	</div>
	<?php endif; ?>
	<?php if ( $sntw_components ) : ?>
	<div class="sntw-filter">
		<label for="sntw-f-component"><?php esc_html_e( 'Plugin or theme', 'sentinel-watch' ); ?></label>
		<select id="sntw-f-component" name="component">
			<option value=""><?php esc_html_e( 'All plugins and themes', 'sentinel-watch' ); ?></option>
			<?php foreach ( $sntw_components as $sntw_prefix => $sntw_comp ) : ?>
				<option value="<?php echo esc_attr( $sntw_prefix ); ?>" <?php selected( $sntw_f( 'component' ), $sntw_prefix ); ?>><?php echo esc_html( Components::label( $sntw_comp ) ); ?></option>
			<?php endforeach; ?>
		</select>
	</div>
	<?php endif; ?>
	<?php if ( $sntw_publishers ) : ?>
	<div class="sntw-filter">
		<label for="sntw-f-publisher"><?php esc_html_e( 'Publisher', 'sentinel-watch' ); ?></label>
		<select id="sntw-f-publisher" name="publisher">
			<option value=""><?php esc_html_e( 'All publishers', 'sentinel-watch' ); ?></option>
			<?php foreach ( $sntw_publishers as $sntw_author => $sntw_prefixes ) : ?>
				<option value="<?php echo esc_attr( $sntw_author ); ?>" <?php selected( $sntw_f( 'publisher' ), $sntw_author ); ?>><?php echo esc_html( $sntw_author . ' (' . count( $sntw_prefixes ) . ')' ); ?></option>
			<?php endforeach; ?>
		</select>
	</div>
	<?php endif; ?>
	<div class="sntw-filter">
		<label for="sntw-f-type"><?php esc_html_e( 'File type', 'sentinel-watch' ); ?></label>
		<select id="sntw-f-type" name="type">
			<option value=""><?php esc_html_e( 'All types', 'sentinel-watch' ); ?></option>
			<?php
			$sntw_types = array(
				'php'      => 'PHP',
				'js'       => 'JavaScript',
				'htaccess' => '.htaccess',
				'ini'      => '.ini',
				'html'     => 'HTML',
				'txt'      => 'TXT',
				'endpoint' => __( 'REST endpoint', 'sentinel-watch' ),
			);
			foreach ( $sntw_types as $sntw_value => $sntw_label ) :
				?>
				<option value="<?php echo esc_attr( $sntw_value ); ?>" <?php selected( $sntw_f( 'type' ), $sntw_value ); ?>><?php echo esc_html( $sntw_label ); ?></option>
			<?php endforeach; ?>
		</select>
	</div>
	<div class="sntw-filter">
		<label for="sntw-f-from"><?php esc_html_e( 'Found from', 'sentinel-watch' ); ?></label>
		<input type="date" id="sntw-f-from" name="date_from" value="<?php echo esc_attr( $sntw_f( 'date_from' ) ); ?>">
	</div>
	<div class="sntw-filter">
		<label for="sntw-f-to"><?php esc_html_e( 'Found until', 'sentinel-watch' ); ?></label>
		<input type="date" id="sntw-f-to" name="date_to" value="<?php echo esc_attr( $sntw_f( 'date_to' ) ); ?>">
	</div>
	<div class="sntw-filter sntw-filter-grow">
		<label for="sntw-f-s"><?php esc_html_e( 'Path contains', 'sentinel-watch' ); ?></label>
		<input type="search" id="sntw-f-s" name="s" value="<?php echo esc_attr( $sntw_f( 'search' ) ); ?>">
	</div>
	<div class="sntw-filter sntw-filter-actions">
		<button type="submit" class="button"><?php esc_html_e( 'Filter', 'sentinel-watch' ); ?></button>
		<a class="button-link" href="<?php echo esc_url( Admin::url( Admin::PAGE_FINDINGS ) ); ?>"><?php esc_html_e( 'Reset', 'sentinel-watch' ); ?></a>
	</div>
</form>

<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="sntw-card sntw-findings" data-sntw-review-form>
	<input type="hidden" name="action" value="sntw_review">
	<?php wp_nonce_field( 'sntw_review' ); ?>
	<div class="sntw-table-head">
		<p class="sntw-count" aria-live="polite">
			<?php
			/* translators: %s: number of findings. */
			printf( esc_html( _n( '%s finding', '%s findings', (int) $sntw['total'], 'sentinel-watch' ) ), esc_html( number_format_i18n( (int) $sntw['total'] ) ) );
			?>
		</p>
		<a class="button" href="<?php echo esc_url( $sntw_export_url ); ?>"><?php Ui::out( Ui::icon( 'download' ) ); ?> <span><?php esc_html_e( 'Export CSV', 'sentinel-watch' ); ?></span></a>
	</div>

	<?php if ( ! $sntw['rows'] ) : ?>
		<div class="sntw-empty">
			<?php Ui::out( Ui::icon( 'ok' ) ); ?>
			<p><?php esc_html_e( 'No findings match these filters.', 'sentinel-watch' ); ?></p>
		</div>
	<?php else : ?>
		<fieldset class="sntw-bulk">
			<legend><?php esc_html_e( 'Review the selected findings', 'sentinel-watch' ); ?></legend>
			<label for="sntw-bulk-action" class="screen-reader-text"><?php esc_html_e( 'Decision', 'sentinel-watch' ); ?></label>
			<select id="sntw-bulk-action" name="review_action" required>
				<option value=""><?php esc_html_e( 'Choose a decision…', 'sentinel-watch' ); ?></option>
				<option value="trust"><?php esc_html_e( 'Trusted', 'sentinel-watch' ); ?></option>
				<option value="ignore"><?php esc_html_e( 'Ignored', 'sentinel-watch' ); ?></option>
				<option value="reassess"><?php esc_html_e( 'Review again', 'sentinel-watch' ); ?></option>
			</select>
			<label for="sntw-bulk-scope" class="screen-reader-text"><?php esc_html_e( 'Applies to', 'sentinel-watch' ); ?></label>
			<select id="sntw-bulk-scope" name="scope">
				<option value="finding"><?php esc_html_e( 'Only the selected findings', 'sentinel-watch' ); ?></option>
				<option value="file"><?php esc_html_e( 'All findings in the same files', 'sentinel-watch' ); ?></option>
			</select>
			<label for="sntw-bulk-reason" class="screen-reader-text"><?php esc_html_e( 'Reason (optional)', 'sentinel-watch' ); ?></label>
			<input type="text" id="sntw-bulk-reason" name="reason" placeholder="<?php esc_attr_e( 'Reason (optional)', 'sentinel-watch' ); ?>" maxlength="500">
			<button type="submit" class="button button-primary"><?php esc_html_e( 'Apply', 'sentinel-watch' ); ?></button>
			<button type="submit" class="button" name="bulk_quarantine" value="1" formnovalidate data-sntw-bulk-quarantine><?php esc_html_e( 'Move files to quarantine…', 'sentinel-watch' ); ?></button>
		</fieldset>
		<?php foreach ( $sntw_args as $sntw_key => $sntw_value ) : ?>
			<input type="hidden" name="f[<?php echo esc_attr( (string) $sntw_key ); ?>]" value="<?php echo esc_attr( (string) $sntw_value ); ?>">
		<?php endforeach; ?>
		<input type="hidden" name="all_matching" value="0" data-sntw-all-matching>
		<?php if ( (int) $sntw['total'] > count( $sntw['rows'] ) ) : ?>
			<p class="sntw-select-all-matching" data-sntw-select-all-box hidden>
				<span data-sntw-page-selected>
					<?php
					/* translators: %d: number of findings on this page. */
					echo esc_html( sprintf( __( 'All %d findings on this page are selected.', 'sentinel-watch' ), count( $sntw['rows'] ) ) );
					?>
					<button type="button" class="button-link" data-sntw-select-matching>
						<?php
						/* translators: %s: number of findings that match the filters. */
						echo esc_html( sprintf( __( 'Select all %s findings that match these filters', 'sentinel-watch' ), number_format_i18n( (int) $sntw['total'] ) ) );
						?>
					</button>
				</span>
				<span data-sntw-all-selected hidden>
					<?php
					/* translators: %s: number of findings. */
					echo esc_html( sprintf( __( 'All %s findings that match these filters are selected.', 'sentinel-watch' ), number_format_i18n( (int) $sntw['total'] ) ) );
					?>
					<button type="button" class="button-link" data-sntw-clear-selection><?php esc_html_e( 'Clear selection', 'sentinel-watch' ); ?></button>
				</span>
			</p>
		<?php endif; ?>
		<p class="sntw-row-meta"><?php esc_html_e( 'Tip: hold Shift while clicking a checkbox to select a range.', 'sentinel-watch' ); ?></p>

		<div class="sntw-table-wrap">
			<table class="sntw-table sntw-table-findings">
				<thead>
					<tr>
						<td class="check"><label class="screen-reader-text" for="sntw-check-all"><?php esc_html_e( 'Select all', 'sentinel-watch' ); ?></label><input type="checkbox" id="sntw-check-all" data-sntw-check-all></td>
						<?php
						$sntw_cols = array(
							'severity' => __( 'Risk', 'sentinel-watch' ),
							'type'     => __( 'Type of finding', 'sentinel-watch' ),
							'path'     => __( 'File or endpoint', 'sentinel-watch' ),
							'date'     => __( 'Date', 'sentinel-watch' ),
							'status'   => __( 'Status', 'sentinel-watch' ),
						);
						foreach ( $sntw_cols as $sntw_key => $sntw_label ) :
							if ( 'type' === $sntw_key ) :
								?>
								<th scope="col"><?php echo esc_html( $sntw_label ); ?></th>
								<?php
								continue;
							endif;
							$sntw_is_current = ( $sntw_f( 'orderby' ) ? $sntw_f( 'orderby' ) : 'severity' ) === $sntw_key;
							$sntw_next_order = ( $sntw_is_current && 'desc' !== $sntw_f( 'order' ) ) ? 'desc' : 'asc';
							$sntw_sort_url   = Admin::url(
								Admin::PAGE_FINDINGS,
								array_merge(
									$sntw_args,
									array(
										'orderby' => $sntw_key,
										'order'   => $sntw_next_order,
									)
								)
							);
							?>
							<th scope="col" <?php echo $sntw_is_current ? 'aria-sort="' . esc_attr( 'desc' === $sntw_f( 'order' ) ? 'descending' : 'ascending' ) . '"' : ''; ?>>
								<a href="<?php echo esc_url( $sntw_sort_url ); ?>"><?php echo esc_html( $sntw_label ); ?></a>
							</th>
						<?php endforeach; ?>
						<th scope="col"><span class="screen-reader-text"><?php esc_html_e( 'Details', 'sentinel-watch' ); ?></span></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $sntw['rows'] as $sntw_row ) : ?>
						<?php
						$sntw_rule = Rules::get( (string) $sntw_row->rule_id );
						$sntw_url  = Admin::url( Admin::PAGE_FINDINGS, array( 'finding' => (int) $sntw_row->id ) );
						?>
						<tr>
							<th scope="row" class="check">
								<label class="screen-reader-text" for="sntw-cb-<?php echo esc_attr( (string) $sntw_row->id ); ?>"><?php echo esc_html( $sntw_rule['title'] ); ?></label>
								<input type="checkbox" id="sntw-cb-<?php echo esc_attr( (string) $sntw_row->id ); ?>" name="ids[]" value="<?php echo esc_attr( (string) $sntw_row->id ); ?>" data-sntw-check>
							</th>
							<td><?php Ui::out( Ui::severity_badge( (string) $sntw_row->severity ) ); ?></td>
							<td>
								<a class="sntw-row-title" href="<?php echo esc_url( $sntw_url ); ?>"><?php echo esc_html( $sntw_rule['title'] ); ?></a>
								<span class="sntw-row-meta"><?php echo esc_html( ( $sntw_modules[ $sntw_row->module ] ?? $sntw_row->module ) . ' · ' . Severity::kind_label( (string) $sntw_row->kind ) ); ?></span>
								<?php $sntw_inst = Paths::install_of( (string) $sntw_row->path ); ?>
								<?php if ( '' !== $sntw_inst ) : ?>
									<span class="sntw-tag"><?php echo esc_html( sprintf( /* translators: %s: folder of another WordPress installation. */ __( 'Copy in %s', 'sentinel-watch' ), $sntw_inst . '/' ) ); ?></span>
								<?php endif; ?>
							</td>
							<td class="sntw-path"><code><?php echo esc_html( (string) $sntw_row->path ); ?></code><?php echo $sntw_row->line ? ' <span class="sntw-row-meta">' . esc_html( sprintf( /* translators: %d: line number. */ __( 'line %d', 'sentinel-watch' ), (int) $sntw_row->line ) ) . '</span>' : ''; ?></td>
							<td><?php echo esc_html( Ui::date( (string) $sntw_row->created_at ) ); ?></td>
							<td><?php Ui::out( Ui::status_badge( $sntw_row ) ); ?></td>
							<td><a class="button button-small" href="<?php echo esc_url( $sntw_url ); ?>"><?php esc_html_e( 'Details', 'sentinel-watch' ); ?><span class="screen-reader-text">: <?php echo esc_html( $sntw_rule['title'] ); ?></span></a></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</div>
		<?php Ui::out( Ui::pagination( (int) $sntw['total'], (int) $sntw['per_page'], (int) $sntw['paged'], array_merge( array( 'page' => Admin::PAGE_FINDINGS ), $sntw_args ) ) ); ?>
	<?php endif; ?>
</form>
